def enqueue_scan(scan_id: str) -> None:
    """Sends the job to the scanner worker. Imported lazily so tests can replace it."""
    from orion.tasks.celery_app import celery_app
    celery_app.send_task("orion.run_scan", args=[scan_id], queue="scans")
