import os
from celery import Celery

# ✅ 환경 변수를 config에서 가져오기
from config import redis_client
from dotenv import load_dotenv

# ✅ `.env` 파일 로드
load_dotenv()

# ✅ Celery 인스턴스 생성
celery_app = Celery(
    'app_tasks',
    broker=f'amqp://{RABBITMQ_USER}:{RABBITMQ_PASSWORD}@{RABBITMQ_HOST}:{RABBITMQ_PORT}//',
    backend=f'redis://{REDIS_HOST}:{REDIS_PORT}/{REDIS_DB}'
)

# ✅ Celery 설정 최적화
celery_app.conf.update(
    task_routes={
        'workers.tasks.*': {'queue': 'app_queue'}
    },
    worker_concurrency=4,  # 병렬 실행 가능
    task_acks_late=True,  # 작업이 끝난 후 RabbitMQ에서 삭제
    result_expires=3600,  # 1시간 후 결과 삭제
)

# ✅ 태스크 자동 검색 (workers.tasks 폴더에서)
celery_app.autodiscover_tasks(['workers.tasks'])

if __name__ == '__main__':
    celery_app.worker_main()
