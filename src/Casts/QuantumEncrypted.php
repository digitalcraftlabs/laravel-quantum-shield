<?php
declare(strict_types=1);
namespace DigitalCraftLabs\QuantumShield\Casts;

use Illuminate\Contracts\Database\Eloquent\CastsAttributes;
use Illuminate\Database\Eloquent\Model;
use DigitalCraftLabs\QuantumShield\EnvelopeManager;
use RuntimeException;
use SensitiveParameter;

/** String-only cast. Requires a stable context attribute populated before assignment. */
final class QuantumEncrypted implements CastsAttributes
{
    public function __construct(private readonly string $contextAttribute='encryption_context') {}

    public function get(Model $model,string $key,mixed $value,array $attributes): ?string
    {
        if ($value===null) { return null; }
        if (!is_string($value) || strlen($value)>22400000 || !str_starts_with($value,'qs1:')) {
            throw new RuntimeException('Invalid encrypted attribute');
        }
        $payload=base64_decode(substr($value,4),true);
        if ($payload===false) { throw new RuntimeException('Invalid encrypted attribute'); }
        return app(EnvelopeManager::class)->decrypt($payload,$this->context($model,$key,$attributes));
    }

    public function set(Model $model,string $key,#[SensitiveParameter] mixed $value,array $attributes): ?string
    {
        if ($value===null) { return null; }
        if (!is_string($value)) { throw new RuntimeException('Encrypted attribute must be a string'); }
        return 'qs1:'.base64_encode(app(EnvelopeManager::class)->encrypt($value,$this->context($model,$key,$attributes)));
    }

    private function context(Model $model,string $key,array $attributes): string
    {
        $id=$attributes[$this->contextAttribute]??null;
        if (!is_string($id) || $id==='' || strlen($id)>256) {
            throw new RuntimeException('Stable encryption context is required before assigning encrypted attributes');
        }
        return json_encode([$model->getTable(),$key,$id],JSON_THROW_ON_ERROR);
    }
}
