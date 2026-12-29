# Remote Attestation Verifier

Checks whether ESPHome devices run the expected firmware: it verifies the signed tokens of the devices and compares them with the firmware you approved. It is one part of [Remote Attestation for ESPHome](https://github.com/michisec/remote-attestation-for-esphome). **Start there** if you want to set everything up, including the [dashboard](https://github.com/michisec/remote-attestation-dashboard) and the [integration for Home Assistant](https://github.com/michisec/remote-attestation-homeassistant).

This repository also contains [attctl](docs/attctl.md), which does everything in the terminal.

This is an independent community project, not affiliated with or endorsed by ESPHome or the Open Home Foundation.

## Running it

The [dashboard](https://github.com/michisec/remote-attestation-dashboard) has a Compose file for both. The verifier alone:

```bash
docker build -t att-verifier .
```

```bash
docker run -d --name verifier --restart unless-stopped -p 8080:8080 -v att-data:/data att-verifier
```

At the first start the verifier generates an admin token, which protects all changes. Show it with:

```bash
docker exec verifier /verifier token
```

To choose it yourself, set `ATT_ADMIN_TOKEN`, for example with `--env-file verifier.env`. It then takes precedence over the generated one.

| Variable | Meaning |
|---|---|
| `ATT_ADMIN_TOKEN` | Protects the registration of devices and firmware, at least 16 characters. If it is not set, the verifier generates a token and keeps it unencrypted in `admin-token` next to the database. |
| `ATT_NONCE_TTL` | Validity of a nonce, default `60s` |
| `ATT_DB`, `ATT_LISTEN` | Default `/data/verifier.db` and `:8080` |

It only speaks HTTP and is meant for the home network, otherwise put a TLS proxy in front. **Anyone on the network can view the results, changes need the token.** What is detected and what is not is in the [threat model](https://github.com/michisec/remote-attestation-for-esphome/blob/main/docs/threat-model.md).

The image builds for `amd64` and `arm64`, for example on a Raspberry Pi. To build for the other one, add `--platform linux/arm64` or `--platform linux/amd64`. This needs BuildKit, the default builder of Docker.

## More

| Document | Content |
|---|---|
| [attctl](docs/attctl.md) | everything in the terminal |
| [EAT profiles](docs/eat-profile/README.md), [CDDL](docs/eat-profile/token.cddl) | which profiles exist and what the tokens of the devices contain |
| [Development](docs/development.md) | packages, tests, releases |

## License

[Apache License 2.0](LICENSE)
