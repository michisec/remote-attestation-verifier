<div align="center">

<img src="docs/icon.svg" alt="" width="80">

# Remote Attestation Verifier

**Check whether your ESPHome devices run the firmware you approved.**

[![Release](https://img.shields.io/github/v/release/michisec/remote-attestation-verifier?include_prereleases&label=release)](https://github.com/michisec/remote-attestation-verifier/releases)
[![Test](https://img.shields.io/github/actions/workflow/status/michisec/remote-attestation-verifier/test.yml?branch=main&label=test)](https://github.com/michisec/remote-attestation-verifier/actions/workflows/test.yml)
[![Platforms](https://img.shields.io/badge/docker-amd64%20%7C%20arm64-2496ED?logo=docker&logoColor=white)](https://github.com/michisec/remote-attestation-verifier/pkgs/container/remote-attestation-verifier)
[![License](https://img.shields.io/github/license/michisec/remote-attestation-verifier)](LICENSE)

</div>

Your devices sign a report about the software they are running. The verifier, a small server in your home network, compares it with the firmware you approved. The [dashboard](https://github.com/michisec/remote-attestation-dashboard) and the [integration for Home Assistant](https://github.com/michisec/remote-attestation-homeassistant) show the outcome.

## Features

- **Signature:** only accepts reports signed with the key of a registered device
- **Freshness:** every check uses a new random number (nonce), so old reports cannot be sent again
- **Firmware:** only versions you approved count as trusted
- **History:** keeps the latest 200 results of every device
- **Terminal:** [attctl](#attctl) adds devices, registers firmware and starts checks

## Get started

You need Docker and a device prepared with [Remote Attestation for ESPHome](https://github.com/michisec/remote-attestation-for-esphome). To get the dashboard too, follow [its README](https://github.com/michisec/remote-attestation-dashboard#get-started) instead.

1. Start the verifier:

   ```bash
   docker run -d --name verifier --restart unless-stopped -p 8080:8080 -v att-data:/data ghcr.io/michisec/remote-attestation-verifier:latest
   ```

2. Show the admin token. The verifier creates it at the first start:

   ```bash
   docker exec verifier /verifier token
   ```

3. The verifier now listens on `http://localhost:8080`. Add your first device with [attctl](#attctl).

> [!IMPORTANT]
> Only use it in your home network, it speaks plain HTTP. Anyone on the network can view the results, changes need the token. What is detected and what is not is in the [threat model](https://github.com/michisec/remote-attestation-for-esphome/blob/main/docs/threat-model.md).

## attctl

The command line tool is part of this repository. Install it from a clone with [Go](https://go.dev/dl/). The folder `bin` in the output of `go env GOPATH` must be in your `PATH`.

```bash
go install ./cmd/attctl
```

Save the address of the verifier and the admin token once, then add a device. `my-device.yaml` stands for the ESPHome configuration of your device, `ADDRESS` for its IP address. ESPHome must have built the firmware on this computer before, with `esphome compile my-device.yaml`.

```bash
attctl setup --verifier http://localhost:8080
```

```bash
attctl enroll my-device.yaml --host ADDRESS
```

| Command | Meaning |
|---|---|
| `attctl check my-device.yaml` | Check the device now |
| `attctl deploy my-device.yaml` | Build new firmware, register it, upload it over Wi-Fi and check the device |
| `attctl firmware my-device.yaml` | Only register the firmware that was built |
| `attctl test my-device.yaml` | Check without your own verifier, for trying it out |

`attctl <command> -h` shows all options.

## Home Assistant app

On Home Assistant OS, you can install one app instead of using Docker. **It contains both the verifier and the dashboard.** The [README of the dashboard](https://github.com/michisec/remote-attestation-dashboard#home-assistant-app) explains how.

## Settings

With Docker, set these with `-e` or `--env-file` in the `docker run` command:

| Variable | Default | Meaning |
|---|---|---|
| `ATT_ADMIN_TOKEN` | generated | Protects the registration of devices and firmware, at least 16 characters. A generated token is kept unencrypted in `admin-token` next to the database. |
| `ATT_NONCE_TTL` | `60s` | How long a nonce is valid, from `1s` to `1h` |
| `ATT_DB` | `/data/verifier.db` | Path of the database |
| `ATT_LISTEN` | `:8080` | Address and port of the verifier |

## Token format

The signed reports are Entity Attestation Tokens (EAT, RFC 9711). The [EAT profiles](docs/eat-profile/README.md) describe what they contain, the [CDDL](docs/eat-profile/token.cddl) defines the exact structure.

## Development

In a clone of this repository, `docker build -t att-verifier .` builds the image from source. `go test ./...` runs the tests. The rules for changes are in [AGENTS.md](AGENTS.md).

## License

[Apache License 2.0](LICENSE). This is an independent community project, not affiliated with or endorsed by ESPHome or the Open Home Foundation.
