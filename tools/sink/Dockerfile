FROM python:3.12-slim
RUN pip install --no-cache-dir "aiosmtpd>=1.4"
COPY sink.py /sink.py
EXPOSE 8080 1025
CMD ["python", "-u", "/sink.py"]
