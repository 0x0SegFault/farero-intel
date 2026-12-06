# Contributing to farero-intel

Thank you for your help. This repository is at the design stage. The most useful help is
a careful review of [`docs/design/`](docs/design/).

## How to help now

- **Review the design.** Open an issue that names the document and the section, and says
  what is wrong, missing or unsafe.
- **Point to open tools and data** that we should reuse instead of writing our own.
- **Legal and safety review** of sample handling, from people who work with helplines,
  CERTs or survivors of tech abuse.

## Rules for every contribution

These come from the design and do not change:

- **Static analysis only.** Do not add code that connects to, resolves, probes or scans
  an indicator, even "just to check".
- **No samples in this repository** or in issues. Refer to a sample by its SHA-256 and a
  public source.
- **No victim data**, and no indicators from a private investigation unless the owner
  allows it.
- Use `example.com`, `example.net`, `192.0.2.0/24` and `198.51.100.0/24` in tests and docs.

## Where things go

| You want to | Go to |
|---|---|
| Change the indicator format or add a feed importer | [farero-detect](https://github.com/0x0SegFault/farero-detect) |
| Add a detection rule | [farero-detect](https://github.com/0x0SegFault/farero-detect) |
| Change the Android app | [farero-collector](https://github.com/0x0SegFault/farero-collector) |

## Writing and commits

Plain English: short sentences, active voice, no marketing. One topic per commit; the
first line says what changes, in the imperative.

## Conduct

Be kind and direct. Harassment, doxxing or attempts to use Farero against a person are not
accepted and lead to a ban.
