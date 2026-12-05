from orion.tasks.celery_app import celery_app


@celery_app.task(name="orion.run_scan")
def run_scan(scan_id: str) -> None:
    from orion.engine import execute_scan   # imported here: only the worker needs the scan tools
    execute_scan(scan_id)
