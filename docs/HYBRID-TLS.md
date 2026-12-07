# Hybrid transport security

OpenSSL 3.5 supports X25519MLKEM768 as a TLS 1.3 named group. It is not assumed to be a generic application-level KEM exposed through pkeyutl. The existing ML-KEM envelope is unchanged; do not concatenate secrets or reuse TLS key material as an application encryption key.

For experiments use a TLS endpoint that supports this group and configure both endpoints to require it. Example client diagnostic:

```sh
openssl s_client -connect example.org:443 -servername example.org -verify_hostname example.org -verify_return_error -tls1_3 -groups X25519MLKEM768
```

Replace example.org with your controlled test endpoint. A failed handshake is expected if the endpoint cannot negotiate the required group. Retain normal certificate validation. Hybrid key exchange does not imply post-quantum certificate authentication.

Laravel normally terminates TLS at a web server or reverse proxy. Configure that component separately. The package does not enforce the negotiated TLS group for Laravel HTTP clients or inbound requests. Application-level hybrid KEM remains deferred until a reviewed interoperable construction and compatible backend are available.

Reference: https://docs.openssl.org/3.5/man1/openssl-s_client/
