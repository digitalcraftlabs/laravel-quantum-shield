FROM php:8.4-cli-trixie
RUN apt-get update && apt-get install -y --no-install-recommends openssl git unzip libsqlite3-dev && docker-php-ext-install pdo_sqlite && rm -rf /var/lib/apt/lists/*
COPY --from=composer:2 /usr/bin/composer /usr/bin/composer
WORKDIR /app
ENV QUANTUM_SHIELD_OPENSSL=/usr/bin/openssl
