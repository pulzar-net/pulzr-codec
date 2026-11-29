# Security

pulzr-codec runs other people's code, so its sandbox is the part that matters
most: a codec reaching anything outside its instance (the host, another
codec, a file, the network), running past its time or memory limit, or
crashing the service, is a vulnerability. So is the compile service letting
one caller read another's source.

## Reporting

Report it privately: **Security**, **Report a vulnerability** on this
repository, or email **security@pulzr.net**. Never in a public issue or pull
request. Include the codec or module and the input that show it, and the
version or commit.

You will hear back within three working days. Please give us 90 days, or
until a fix is released if sooner, before disclosing it publicly; we will
credit you in the release notes unless you would rather we did not.

## Supported versions

The latest release, and `main`.

## Deploying it safely

- Run `serve` with authentication (`PULZR_CODEC_AUTH=oidc`) wherever anyone
  but you can reach it. With `PULZR_CODEC_AUTH=none` it binds 127.0.0.1
  unless told otherwise.
- Run `build-serve` where there is nothing to read: no secrets in its
  environment or on its disk, no service account token, a read-only root
  filesystem and a writable `/tmp` of its own. A source can read files at
  compile time (`include_bytes!`).
- Keep `BUILD_WORKERS` at 1 unless every caller may read every other caller's
  code.
