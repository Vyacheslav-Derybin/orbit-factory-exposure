# Exposure stage 1

Build and start the service (the port is configurable with `PORT`):

```sh
docker build -t exposure-stage1 . && docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage1
```

The service stores its durable state under `/app/data` inside the container, which is retained
across a restart of the container.
