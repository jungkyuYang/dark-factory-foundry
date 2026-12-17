# Run Exposure Stage 1

Run these commands from the `stage-1` directory with Docker available.

```sh
docker build -t exposure-stage-1 .
docker run --name exposure-stage-1 -d -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-1
curl --fail http://127.0.0.1:8080/health
```

The service listens on `PORT` and uses local SQLite storage. Restart the same
container to retain its state. To retain state when replacing the container,
mount a named volume at `/var/lib/exposure`. The runtime needs no outbound
network access.
