"""Maven(Java/Kotlin, Spring 등) groupId:artifactId 좌표의 타이포스쿼팅/그룹 사칭 탐지.

PyPI/npm과 이름 체계가 완전히 다르다(패키지명 하나가 아니라 groupId:artifactId 좌표) —
그래서 detector.py의 OFFICIAL_PACKAGES와는 별도로 Maven 전용 목록을 둔다. 편집거리/
글자삽입/교환/유사도 비교 로직 자체는 detector.detect_typosquatting()을 그대로
재사용한다(official_packages 파라미터로 이 목록을 넘긴다).
"""

from __future__ import annotations

from .detector import detect_typosquatting

# Spring/Java 생태계 상위 패키지 — PyPI/npm의 OFFICIAL_PACKAGES와 마찬가지로 주기적으로
# 업데이트가 필요한 큐레이션 목록이다(Maven Central 전체를 대표하지 않음).
OFFICIAL_MAVEN_COORDINATES = {
    # Spring
    "org.springframework:spring-core",
    "org.springframework:spring-context",
    "org.springframework:spring-beans",
    "org.springframework:spring-web",
    "org.springframework:spring-webmvc",
    "org.springframework:spring-tx",
    "org.springframework:spring-jdbc",
    "org.springframework:spring-orm",
    "org.springframework:spring-test",
    "org.springframework:spring-aop",
    "org.springframework:spring-expression",
    "org.springframework.boot:spring-boot",
    "org.springframework.boot:spring-boot-starter",
    "org.springframework.boot:spring-boot-starter-web",
    "org.springframework.boot:spring-boot-starter-test",
    "org.springframework.boot:spring-boot-starter-data-jpa",
    "org.springframework.boot:spring-boot-starter-security",
    "org.springframework.boot:spring-boot-starter-validation",
    "org.springframework.boot:spring-boot-starter-actuator",
    "org.springframework.boot:spring-boot-devtools",
    "org.springframework.security:spring-security-core",
    "org.springframework.security:spring-security-web",
    "org.springframework.security:spring-security-config",
    "org.springframework.security:spring-security-crypto",
    "org.springframework.data:spring-data-jpa",
    "org.springframework.data:spring-data-commons",
    "org.springframework.data:spring-data-redis",
    "org.springframework.cloud:spring-cloud-starter",
    # JSON / 직렬화
    "com.fasterxml.jackson.core:jackson-databind",
    "com.fasterxml.jackson.core:jackson-core",
    "com.fasterxml.jackson.core:jackson-annotations",
    "com.fasterxml.jackson.datatype:jackson-datatype-jsr310",
    "com.google.code.gson:gson",
    "com.google.protobuf:protobuf-java",
    # 공통 유틸
    "com.google.guava:guava",
    "org.apache.commons:commons-lang3",
    "org.apache.commons:commons-io",
    "org.apache.commons:commons-collections4",
    "commons-io:commons-io",
    "commons-codec:commons-codec",
    "commons-beanutils:commons-beanutils",
    "org.projectlombok:lombok",
    "com.zaxxer:HikariCP",
    "org.yaml:snakeyaml",
    "org.modelmapper:modelmapper",
    "org.mapstruct:mapstruct",
    # 로깅
    "org.slf4j:slf4j-api",
    "ch.qos.logback:logback-classic",
    "ch.qos.logback:logback-core",
    "org.apache.logging.log4j:log4j-core",
    "org.apache.logging.log4j:log4j-api",
    # DB / ORM
    "org.hibernate:hibernate-core",
    "org.hibernate.validator:hibernate-validator",
    "mysql:mysql-connector-java",
    "com.mysql:mysql-connector-j",
    "org.postgresql:postgresql",
    "com.h2database:h2",
    "redis.clients:jedis",
    "io.lettuce:lettuce-core",
    "org.mongodb:mongodb-driver-sync",
    # HTTP 클라이언트
    "com.squareup.okhttp3:okhttp",
    "com.squareup.retrofit2:retrofit",
    "org.apache.httpcomponents:httpclient",
    "org.apache.httpcomponents.client5:httpclient5",
    # 인증/보안
    "io.jsonwebtoken:jjwt",
    "io.jsonwebtoken:jjwt-api",
    "io.jsonwebtoken:jjwt-impl",
    # 서블릿/웹서버
    "org.apache.tomcat.embed:tomcat-embed-core",
    "javax.servlet:javax.servlet-api",
    "jakarta.servlet:jakarta.servlet-api",
    # 테스트
    "junit:junit",
    "org.junit.jupiter:junit-jupiter",
    "org.junit.jupiter:junit-jupiter-api",
    "org.junit.jupiter:junit-jupiter-engine",
    "org.mockito:mockito-core",
    "org.mockito:mockito-junit-jupiter",
    "org.assertj:assertj-core",
    # 메시징/빌드도구에서 자주 끌어오는 것들
    "org.apache.kafka:kafka-clients",
    "io.micrometer:micrometer-core",
    "org.springdoc:springdoc-openapi-ui",
    "io.springfox:springfox-swagger2",
}


def _parts(coordinate: str) -> tuple[str, str]:
    group_id, _, artifact_id = coordinate.partition(":")
    return group_id, artifact_id


# artifactId만으로 "어느 groupId여야 정상인지" 역조회 — 같은 artifactId가 여러 groupId에
# 있는 경우(드묾) 먼저 등록된 것을 쓴다. 이름이 겹치는 유명 패키지가 거의 없어 실무상
# 충분하다.
_ARTIFACT_TO_COORDINATE: dict[str, str] = {}
for _coord in OFFICIAL_MAVEN_COORDINATES:
    _artifact_id = _parts(_coord)[1].lower()
    _ARTIFACT_TO_COORDINATE.setdefault(_artifact_id, _coord)


def detect_maven_typosquatting(coordinate: str) -> tuple[bool, str | None]:
    """Maven groupId:artifactId 좌표를 두 가지 패턴으로 검사한다.

    1) 좌표 전체의 편집거리/글자삽입/교환/유사도 — 흔한 오타
       (org.springframework → org.sprintframework).
    2) groupId 사칭 — artifactId는 정식 패키지와 완전히 같은데 groupId만 다른 경우.
       실제 Maven 공급망 공격은 유명한 artifactId를 비공식 groupId로 올리는 형태가
       많아서, 이름이 통째로 다른 groupId("com.evilcorp")는 편집거리 비교로는 못 잡는다
       — artifactId → 정식 groupId 역조회로 따로 확인한다.
    """
    coord = coordinate.strip()
    lowered = coord.lower()

    if lowered in {c.lower() for c in OFFICIAL_MAVEN_COORDINATES}:
        return False, None

    _, artifact_id = _parts(lowered)
    expected = _ARTIFACT_TO_COORDINATE.get(artifact_id)
    if expected and expected.lower() != lowered:
        return True, expected

    return detect_typosquatting(coord, official_packages=OFFICIAL_MAVEN_COORDINATES)
