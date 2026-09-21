from celery import Celery
import sys
import os

# 현재 디렉토리를 Python 모듈 검색 경로에 추가
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
celery_app = Celery(
    'github_tasks',
    broker='amqp://github_user:github_password@localhost:5672/github_vhost',  # ✅ github 전용 Virtual Host 사용
    backend='redis://localhost:6379/0'
)
celery_app.autodiscover_tasks(['tasks'])
celery_app.conf.task_default_queue = 'github_queue'
# ✅ Redis 키 Prefix 설정 (결과 저장 충돌 방지)
celery_app.conf.result_backend_transport_options = {
    'key_prefix': 'github_tasks'
}
