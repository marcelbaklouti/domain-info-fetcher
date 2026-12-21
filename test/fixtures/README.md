# Test fixtures

Certificates and private keys in this folder exist only for the automated tests. They are issued
by a throwaway certificate authority for the reserved `.test` top-level domain, are not trusted by
any system, and must never be used outside the test suite.

Files were generated with OpenSSL using `openssl.cnf` in this folder.
