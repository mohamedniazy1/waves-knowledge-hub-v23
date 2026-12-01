FROM debian:bookworm-slim AS build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake git libpq-dev libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY cpp-backend ./cpp-backend
RUN cmake -S cpp-backend -B build -DCMAKE_BUILD_TYPE=Release \
    && cmake --build build --config Release --parallel 2

FROM debian:bookworm-slim AS runtime
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpq5 libssl3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/build/waves-cpp-api /app/waves-cpp-api
COPY frontend /app/frontend
ENV FRONTEND_DIR=/app/frontend
ENV PORT=8080
EXPOSE 8080
CMD ["/app/waves-cpp-api"]
