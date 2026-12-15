FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1
RUN useradd -r -u 10001 -s /usr/sbin/nologin recon
COPY service.py /service.py
USER recon
EXPOSE 2121 9200 7331 2100 4444 8080 5151
CMD ["python3", "/service.py"]
