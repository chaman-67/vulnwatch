FROM python:3.12-alpine
WORKDIR /app
RUN pip install --no-cache-dir "psycopg[binary]==3.3.10"
COPY vulnwatch.py web.py dbcompat.py clientmail.py migrate_sqlite_to_pg.py /app/
RUN adduser -D -u 10001 vw && mkdir /data && chown vw /data
USER vw
ENV VULNWATCH_CONFIG=/app/config.json VULNWATCH_DB=/data/vulnwatch.db
CMD ["python3", "/app/vulnwatch.py", "loop", "--interval", "600"]
