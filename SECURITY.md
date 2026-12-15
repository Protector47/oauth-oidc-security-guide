# Security policy

This repo is documentation, examples, and a small Python package. It holds no secrets and runs no services.

## Reporting a problem

If you find something here that would weaken a reader's security if they followed it (a wrong validation step, a linter rule that misses a risky setting, an example that grants too much), open an issue. If you think it should not be public until fixed, use GitHub private vulnerability reporting on this repository (Security tab, "Report a vulnerability").

Include the file, the control id or rule id if there is one, what is wrong, and what you think it should say.

## If you find a real credential here

There should be none. JWKS fixtures contain public keys from RFC examples. If you find something that looks like a real token or private key, report it privately as above and do not test it.

## Scope

Reports about third party libraries, IdPs, or authorization servers go to those projects. Reports about systems you do not own are out of scope.
