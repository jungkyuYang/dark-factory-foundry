# Run Exposure Stage 4

Run these commands from the `stage-4` directory with Docker available.

```sh
docker build -t exposure-stage-4 .
docker run --name exposure-stage-4 -d -e PORT=8080 -p 127.0.0.1:8080:8080 exposure-stage-4
curl --fail http://127.0.0.1:8080/health
```

The service listens on `PORT` and uses local SQLite storage. Restart the same
container to retain its state. To retain state when replacing the container,
mount a named volume at `/var/lib/exposure`. The runtime needs no outbound
network access.

Open [the operations dashboard](http://127.0.0.1:8080/dashboard) and enter the
ops token from the loaded fleet configuration. To migrate a fleet from an
earlier stage (Stage 1, Stage 2, or Stage 3), send the JSON from its
`GET /_test/export` to Stage 4's `POST /_test/import`. After importing from an
earlier stage, scans before the export's highest day are rejected with
`409 stale_time`, `known` views begin at that day, and `as_of` views preserve
the source stage's available history floor.
