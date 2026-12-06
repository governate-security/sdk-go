# Governate SDK for Go

The Go library for working with a [Governate](https://v2.governate.com) installation: your organisation's own server for protecting documents.

It is used by Governate's server, command-line tool and browser code, and is the base of the SDK for developers.

## What is here

| Package | What it does |
| --- | --- |
| `client` | Talks to an installation: sign in or use an API key, protect and open files, share, set permissions, list policies, ask for tickets that show a file in your own page. |
| `device` | This machine or program as one of the installation's devices: its own ML-KEM-1024 and ML-DSA-87 keys, kept between runs. |
| `gvf` | The protected file format (`.gvf`): reading, writing, encrypting and decrypting. |
| `keywrap` | Wrapping a file's key to an installation or a recipient, with post-quantum key establishment. |
| `sign` | Signatures (ML-DSA-87), for file headers and licences. |
| `policy` | The permissions a file carries: what readers may do, and its limits. |
| `parallel` | Running work over many files at once. |
| `browser`, `cmd/gvwasm` | The same encryption built for browsers, as WebAssembly. |

Only Go's standard library is used; there are no other dependencies.

## Using it

A program uses an API key, made by an administrator under **Programs** and held to the rights it was given:

```go
gv, err := client.New("https://docs.example.com", os.Getenv("GOVERNATE_KEY"))
if err != nil {
	return err
}
id, err := gv.ProtectWithPolicy(ctx, out, in, "Confidential")
```

The file is encrypted on the machine the program runs on. The installation receives its wrapped key and never the readable file. A person can sign in with `client.Login` instead.

**As a device.** Register the program once and keep the device: file keys then come wrapped to its own key, and every request is signed by it, so the API key alone, copied elsewhere, opens nothing. An installation that releases files only to approved devices requires it.

```go
d, err := device.New("Report builder", "sdk")
err = gv.RegisterDevice(ctx, d) // also ties this sign-in to the device
saved, err := d.Marshal()       // keep it, readable only by this program
```

**In your own page.** Ask for a ticket for the person looking, and hand it to the installation's `<governate-file>` element. The installation decides whether that person may see the file now, and the view counts as their opening it:

```go
// people sign in through the installation: SignInURL, then SignIn with the code
person, err := gv.SignIn(ctx, code, "https://portal.example.com/auth/callback")
ticket, err := gv.TicketFor(ctx, fileID, person.Token)
```

## Examples

Runnable against your own installation; each says at its top what it needs.

| Example | What it shows |
| --- | --- |
| [`examples/protect-and-share`](examples/protect-and-share) | Protect a file with a policy, keep it on the installation, share it, let the reader print it three times. |
| [`examples/show-in-page`](examples/show-in-page) | A small website behind a sign-in screen: people sign in through your Governate server, and see a protected document only if they are allowed to. |
| [`examples/program-device`](examples/program-device) | Make a program one of the installation's devices, keep it between runs, and open a protected file with it. |

Step-by-step guides are in the installation's documentation, under Cookbook.

## Status

Early. The packages here are what Governate's own server, command-line tool and browser code run on, so they are exercised daily, but the interface for developers is still growing and may change before version 1.

Planned: a thin mode in which the server encrypts, and webhook signature checks.

The library does nothing without a Governate installation to talk to.

## Licence

Apache License 2.0: see `LICENSE` and `NOTICE`. Every source file carries its licence in a header (`SPDX-License-Identifier: Apache-2.0`).

In short: you may use, change and redistribute this library, in open or closed products, as long as you keep the licence and notices. The licence includes a patent grant from its contributors. It does not grant use of the Governate name or logo.

The Governate server this library talks to is a separate product under its own commercial licence.

## Tests

```
go test ./...
```
