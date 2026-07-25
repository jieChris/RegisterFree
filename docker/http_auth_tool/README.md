# HTTP register tool mount point

Put the external HTTP register tool here when using `REGISTRATION_MODE=http`.

The container expects:

```text
docker/http_auth_tool/_toolcore/
```

The `_toolcore` directory is not part of this repository, so it is mounted at runtime instead of baked into the image.
