FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --upgrade pip setuptools \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && python -m pip uninstall -y pip setuptools \
    && python -c "import importlib.util; assert importlib.util.find_spec('pip') is None; assert importlib.util.find_spec('setuptools') is None" \
    && groupadd --gid 10001 recon \
    && useradd --uid 10001 --gid recon --create-home --shell /usr/sbin/nologin recon \
    && mkdir -p /app/reports \
    && chown -R recon:recon /app
COPY --chown=recon:recon . .
USER 10001:10001
ENTRYPOINT ["python", "recon_tool.py"]
