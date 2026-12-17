# Run Exposure Stage 2

Run these commands from the `stage-2` directory with Docker available.

```sh
docker build -t exposure-stage-2 .
docker run --name exposure-stage-2 -d -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-2
curl --fail http://127.0.0.1:8080/health
```

The service listens on `PORT` and uses local SQLite storage. Restart the same
container to retain its state. To retain state when replacing the container,
mount a named volume at `/var/lib/exposure`. The runtime needs no outbound
network access.

Open [the operations dashboard](http://127.0.0.1:8080/dashboard) and enter the
ops token from the loaded fleet configuration. To migrate a Stage 1 fleet,
send the JSON from its `GET /_test/export` to Stage 2's `POST /_test/import`.
