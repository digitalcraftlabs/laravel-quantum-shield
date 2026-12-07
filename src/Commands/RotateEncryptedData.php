<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Commands;

use DigitalCraftLabs\QuantumShield\Casts\QuantumEncrypted;
use DigitalCraftLabs\QuantumShield\Contracts\KeyRing;
use DigitalCraftLabs\QuantumShield\EnvelopeManager;
use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Model;
use RuntimeException;
use Throwable;

/** Batch-transactional rotation for a model attribute using QuantumEncrypted. */
final class RotateEncryptedData extends Command
{
    protected $signature='quantum-shield:data:rotate {model : Fully qualified Eloquent model class} {column : QuantumEncrypted attribute} {--chunk-size=100 : Rows per database transaction (1-1000)} {--after-id= : Resume after this model primary key} {--dry-run : Decrypt and inspect without writing}';
    protected $description='Re-encrypt a QuantumEncrypted model attribute with the active key';

    public function handle(EnvelopeManager $envelopes,KeyRing $keys): int
    {
        $class=(string)$this->argument('model');
        $column=(string)$this->argument('column');
        $chunkSize=filter_var($this->option('chunk-size'),FILTER_VALIDATE_INT);
        if ($chunkSize===false || $chunkSize<1 || $chunkSize>1000) {
            $this->error('Chunk size must be an integer from 1 to 1000.');
            return self::FAILURE;
        }
        if (!class_exists($class) || !is_subclass_of($class,Model::class)) {
            $this->error('The model must be an existing Eloquent model class.');
            return self::FAILURE;
        }
        if (!preg_match('/\A[a-zA-Z_][a-zA-Z0-9_]*\z/',$column)) {
            $this->error('Invalid attribute name.');
            return self::FAILURE;
        }

        /** @var Model $model */
        $model=new $class();
        $cast=$model->getCasts()[$column]??null;
        if (!is_string($cast) || explode(':',$cast,2)[0]!==QuantumEncrypted::class) {
            $this->error('The selected attribute must use the QuantumEncrypted cast.');
            return self::FAILURE;
        }
        if (!$model->getConnection()->getSchemaBuilder()->hasColumn($model->getTable(),$column)) {
            $this->error('The selected attribute does not exist on the model table.');
            return self::FAILURE;
        }

        try {
            $activeId=$keys->activeId();
        } catch (Throwable) {
            $this->error('The active key could not be loaded.');
            return self::FAILURE;
        }

        $afterId=$this->option('after-id');
        $cursor=is_string($afterId) && $afterId!=='' ? rawurldecode($afterId) : null;
        $dryRun=(bool)$this->option('dry-run');
        $scanned=0;
        $rotated=0;

        try {
            while (true) {
                $batch=$model->getConnection()->transaction(function() use ($model,$column,$chunkSize,$cursor,$dryRun,$activeId,$envelopes): array {
                    $query=$model->newQuery()->orderBy($model->getKeyName())->limit($chunkSize)->lockForUpdate();
                    if ($cursor!==null && $cursor!=='') {
                        $query->where($model->getKeyName(),'>',$cursor);
                    }
                    $records=$query->get();
                    if ($records->isEmpty()) {
                        return ['last'=>null,'scanned'=>0,'rotated'=>0];
                    }

                    $changed=0;
                    foreach ($records as $record) {
                        $plaintext=$record->getAttribute($column);
                        if ($plaintext===null) {
                            continue;
                        }
                        if (!is_string($plaintext)) {
                            throw new RuntimeException('Encrypted attribute did not decrypt to a string');
                        }
                        $stored=$record->getRawOriginal($column);
                        if (!is_string($stored) || !str_starts_with($stored,'qs1:')) {
                            throw new RuntimeException('Invalid encrypted attribute');
                        }
                        $payload=base64_decode(substr($stored,4),true);
                        if ($payload===false) {
                            throw new RuntimeException('Invalid encrypted attribute');
                        }
                        // getAttribute() above authenticated and decrypted the payload.
                        if ($envelopes->keyId($payload)===$activeId) {
                            continue;
                        }
                        if (!$dryRun) {
                            $record->setAttribute($column,$plaintext);
                            if (!$record->save()) {
                                throw new RuntimeException('Could not persist encrypted attribute');
                            }
                        }
                        $changed++;
                    }

                    $lastId=$records->last()->getKey();
                    if (!is_string($lastId) && !is_int($lastId)) {
                        throw new RuntimeException('Unsupported primary key value');
                    }
                    return ['last'=>(string)$lastId,'scanned'=>$records->count(),'rotated'=>$changed];
                });

                if ($batch['scanned']===0) {
                    break;
                }
                $cursor=$batch['last'];
                $scanned+=$batch['scanned'];
                $rotated+=$batch['rotated'];
                $this->line('Committed checkpoint --after-id='.rawurlencode((string)$cursor));
            }
        } catch (Throwable) {
            $this->error('Rotation stopped. The current batch was rolled back; resume after the last committed checkpoint.');
            return self::FAILURE;
        }

        $verb=$dryRun?'Would re-encrypt':'Re-encrypted';
        $this->info($verb.' '.$rotated.' of '.$scanned.' rows with active key '.$activeId.'.');
        if ($dryRun) {
            $this->comment('Dry run completed; no database rows were changed.');
        }
        return self::SUCCESS;
    }
}
