<?php
return [
    'provider' => env('QUANTUM_SHIELD_PROVIDER'),
    'openssl_binary' => env('QUANTUM_SHIELD_OPENSSL','/usr/bin/openssl'),
    'key_store' => env('QUANTUM_SHIELD_KEY_STORE'),
    'key_directory' => env('QUANTUM_SHIELD_KEY_DIRECTORY',storage_path('app/private/quantum-shield')),
    'master_key' => env('QUANTUM_SHIELD_MASTER_KEY'),
];
