# Governate SDK for Go

The Go library for working with a [Governate](https://v2.governate.com) installation: your organisation's own server for protecting documents.

It is used by Governate's server, command-line tool and browser code, and is the base of the SDK for developers.

## What is here

| Package | What it does |
| --- | --- |
| `client` | Talks to an installation: sign in, protect and open files, share, set permissions, list policies. |
| `gvf` | The protected file format (`.gvf`): reading, writing, encrypting and decrypting. |
| `keywrap` | Wrapping a file's key to an installation or a recipient, with post-quantum key establishment. |
| `sign` | Signatures (ML-DSA-87), for file headers and licences. |
| `policy` | The permissions a file carries: what readers may do, and its limits. |
| `parallel` | Running work over many files at once. |
| `browser`, `cmd/gvwasm` | The same encryption built for browsers, as WebAssembly. |

Only Go's standard library is used; there are no other dependencies.

## Using it

```go
c, err := client.Login(ctx, "https://docs.example.com", email, password)
if err != nil {
	return err
}
id, err := c.ProtectWithPolicy(ctx, out, in, "Confidential")
```

The file is encrypted on the machine the program runs on. The installation receives its wrapped key and never the readable file.

## Status

Early. The packages here are what Governate's own server, command-line tool and browser code run on, so they are exercised daily, but the interface for developers is still growing and may change before version 1.

Planned: signing in with an API key, a thin mode in which the server encrypts, tickets for showing a protected file inside your own web page, webhook signature checks, and runnable examples.

The library does nothing without a Governate installation to talk to.

## Licence

Apache License 2.0: see `LICENSE` and `NOTICE`. Every source file carries its licence in a header (`SPDX-License-Identifier: Apache-2.0`).

In short: you may use, change and redistribute this library, in open or closed products, as long as you keep the licence and notices. The licence includes a patent grant from its contributors. It does not grant use of the Governate name or logo.

The Governate server this library talks to is a separate product under its own commercial licence.

## Tests

```
go test ./...
```
