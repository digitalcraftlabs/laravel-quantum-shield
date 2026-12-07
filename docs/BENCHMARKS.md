# Reproducible benchmarks

Run docker compose run --build --rm test composer install --no-interaction and then docker compose run --rm -T test php benchmarks/run.php 100.

The runner emits JSON with p50/p95/p99, mean latency, operations per second, encoded sizes and PHP peak memory. It uses 1 KiB random payloads, three warm-up iterations per operation and a single process. OpenSSL CLI startup and filesystem I/O are included. Child process memory is not included. PHP OpenSSL library version may differ from the CLI executable; record openssl version and machine details separately. Laravel AES-CBC with MAC is a symmetric baseline, not an equivalent public-key security model.

The manual GitHub Actions workflow publishes the report artifact. Do not infer production latency from shared CI runners. No measured results are claimed until a run is collected.
