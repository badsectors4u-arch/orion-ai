import os

from celery import Celery

_url = os.environ.get("REDIS_URL", "redis://localhost:6379/0")
celery_app = Celery("orion", broker=_url, include=["orion.tasks.scan_tasks"])
celery_app.conf.update(
    task_default_queue="scans",
    task_acks_late=True,
    task_ignore_result=True,
    task_serializer="json",
    accept_content=["json"],          # never accept pickle messages
    result_serializer="json",
    worker_prefetch_multiplier=1,
    task_soft_time_limit=12600,
    task_time_limit=14400,
    broker_connection_retry_on_startup=True,
)


@celery_app.task(name="orion.ping")
def ping() -> str:
    return "pong"
