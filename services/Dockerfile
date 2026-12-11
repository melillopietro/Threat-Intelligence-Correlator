FROM python:3.12-slim
ARG SERVICE
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/srv
WORKDIR /srv
COPY common/requirements.txt /tmp/common-req.txt
COPY ${SERVICE}/requirements.txt /tmp/svc-req.txt
RUN pip install --no-cache-dir -r /tmp/common-req.txt -r /tmp/svc-req.txt
COPY common/tic /srv/tic
COPY ${SERVICE} /srv/svc
RUN useradd -r -u 10001 app && chown -R app /srv
USER app
EXPOSE 8000
CMD ["uvicorn", "svc.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-access-log"]
