# SOC engine and AI analyst (docs/10). One image, two services: the engine (Sigma rules -> alerts -> incidents every minute)
# runs with no network at all; the analyst (triage.py) is the only part that reaches the internet.
FROM python:3.15-slim
RUN pip install --no-cache-dir pyyaml==6.0.4 anthropic==2.18.0
WORKDIR /app
COPY engine.py triage.py ./
COPY rules ./rules
USER nobody
CMD ["python", "engine.py"]
