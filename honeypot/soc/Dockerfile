# SOC engine (docs/10): Sigma rules -> alerts -> incidents every minute, from the collector's database.
# No network at all (compose network_mode: none); it only reads events and writes the SOC tables.
FROM python:3.15-slim
RUN pip install --no-cache-dir pyyaml==6.0.4
WORKDIR /app
COPY engine.py ./
COPY rules ./rules
USER nobody
CMD ["python", "engine.py"]
