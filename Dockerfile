FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir --upgrade pip setuptools \
    && python -m pip install --no-cache-dir -r requirements.txt \
    && python -c "import setuptools; assert tuple(map(int, setuptools.__version__.split('.')[:2])) >= (78, 1)" \
    && groupadd --gid 10001 recon \
    && useradd --uid 10001 --gid recon --create-home --shell /usr/sbin/nologin recon \
    && mkdir -p /app/reports \
    && chown -R recon:recon /app
COPY --chown=recon:recon . .
USER 10001:10001
ENTRYPOINT ["python", "recon_tool.py"]
