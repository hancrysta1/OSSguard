import os
import redis
from celery import Celery
from dotenv import load_dotenv

# ✅ .env 파일 로드 (현재 프로젝트 루트에서 불러오기)
load_dotenv()

# ✅ 환경 변수에서 Redis & RabbitMQ 정보 가져오기
REDIS_HOST = os.getenv("REDIS_HOST")
REDIS_PORT = os.getenv("REDIS_PORT")
REDIS_DB = os.getenv("REDIS_DB")

RABBITMQ_USER = os.getenv("RABBITMQ_USER")
RABBITMQ_PASSWORD = os.getenv("RABBITMQ_PASSWORD")
RABBITMQ_HOST = os.getenv("RABBITMQ_HOST")
RABBITMQ_PORT = os.getenv("RABBITMQ_PORT")

# ✅ Redis 클라이언트 생성 (한 번만 설정)
redis_client = redis.Redis(
    host=REDIS_HOST, 
    port=int(REDIS_PORT), 
    db=int(REDIS_DB), 
    decode_responses=True
)

# ✅ Celery 브로커 & 백엔드 설정 (한 번만 설정)
celery_app = Celery(
    'tasks',
    broker=f'amqp://{RABBITMQ_USER}:{RABBITMQ_PASSWORD}@{RABBITMQ_HOST}:{RABBITMQ_PORT}//',
    backend=f'redis://{REDIS_HOST}:{REDIS_PORT}/{REDIS_DB}'
)
