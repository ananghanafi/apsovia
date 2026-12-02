"""gunicorn settings for APSOVIA (production web server behind nginx).

    gunicorn -c deploy/gunicorn.conf.py config.wsgi
"""
import multiprocessing
import os

bind = os.getenv("GUNICORN_BIND", "127.0.0.1:8000")      # only nginx on the same machine can reach it
workers = int(os.getenv("GUNICORN_WORKERS", min(2 * multiprocessing.cpu_count() + 1, 9)))
threads = 2
timeout = 60                    # a request that takes longer is killed (the slowest page is ~1 s at 5 M events)
graceful_timeout = 30
keepalive = 5
max_requests = 2000             # recycle workers now and then (guards against slow memory growth)
max_requests_jitter = 200
limit_request_line = 8190       # refuse oversized request lines and headers
limit_request_fields = 100
limit_request_field_size = 8190
forwarded_allow_ips = os.getenv("GUNICORN_FORWARDED_ALLOW_IPS", "127.0.0.1")  # trust X-Forwarded-* from nginx only
proxy_allow_ips = forwarded_allow_ips
accesslog = "-"                 # to journald via stdout
errorlog = "-"
access_log_format = '%({x-forwarded-for}i)s %(h)s "%(r)s" %(s)s %(b)s %(M)sms'
