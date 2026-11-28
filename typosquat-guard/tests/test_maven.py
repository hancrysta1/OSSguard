from ossguard_typosquat_guard.maven import detect_maven_typosquatting
from ossguard_typosquat_guard.parsers import collect_dependencies, parse_gradle, parse_pom


def test_official_coordinate_is_not_flagged():
    is_typo, _ = detect_maven_typosquatting("org.springframework:spring-core")
    assert is_typo is False


def test_typo_in_group_id_is_detected():
    # org.springframework → org.sprintframework (편집거리 1)
    is_typo, official = detect_maven_typosquatting("org.sprintframework:spring-core")
    assert is_typo is True
    assert official == "org.springframework:spring-core"


def test_group_id_impersonation_with_correct_artifact_id_is_detected():
    # artifactId는 정식 패키지와 완전히 같은데 groupId만 전혀 다른 경우 — 편집거리로는
    # 못 잡는 "사칭" 패턴이라 별도 역조회로 잡는다.
    is_typo, official = detect_maven_typosquatting("com.evilcorp:spring-core")
    assert is_typo is True
    assert official == "org.springframework:spring-core"


def test_unrelated_coordinate_is_not_flagged():
    is_typo, _ = detect_maven_typosquatting("com.example.myapp:my-internal-lib")
    assert is_typo is False


def test_parse_pom_reads_dependencies_and_plugins(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.write_text(
        """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>5.3.0</version>
    </dependency>
    <dependency>
      <groupId>com.evilcorp</groupId>
      <artifactId>spring-core</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin>
        <groupId>org.apache.maven.plugins</groupId>
        <artifactId>maven-compiler-plugin</artifactId>
      </plugin>
    </plugins>
  </build>
</project>
"""
    )
    coords = parse_pom(str(pom))
    assert "org.springframework:spring-core" in coords
    assert "com.evilcorp:spring-core" in coords
    assert "org.apache.maven.plugins:maven-compiler-plugin" in coords


def test_parse_pom_without_namespace(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.write_text(
        """<project>
  <dependencies>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.13</version>
    </dependency>
  </dependencies>
</project>
"""
    )
    assert parse_pom(str(pom)) == ["junit:junit"]


def test_parse_gradle_groovy_string_literal(tmp_path):
    build = tmp_path / "build.gradle"
    build.write_text(
        """dependencies {
    implementation 'org.springframework:spring-core:5.3.0'
    testImplementation('org.junit.jupiter:junit-jupiter:5.8.0')
}
"""
    )
    coords = parse_gradle(str(build))
    assert "org.springframework:spring-core" in coords
    assert "org.junit.jupiter:junit-jupiter" in coords


def test_parse_gradle_version_built_via_concatenation(tmp_path):
    # 실제 SCADA-LTS(1023 star)의 build.gradle에서 발견한 패턴 — 버전이 변수로
    # 이어붙여져서 리터럴 안에 없다. groupId:artifactId까지는 그래도 뽑아야 한다.
    build = tmp_path / "build.gradle"
    build.write_text(
        """def tomcatVersion = '9.0.86'
dependencies {
    providedCompile 'org.apache.tomcat:tomcat-catalina:' + tomcatVersion
}
"""
    )
    assert parse_gradle(str(build)) == ["org.apache.tomcat:tomcat-catalina"]


def test_parse_gradle_kotlin_dsl(tmp_path):
    build = tmp_path / "build.gradle.kts"
    build.write_text(
        """dependencies {
    implementation("org.springframework:spring-core:5.3.0")
}
"""
    )
    assert parse_gradle(str(build)) == ["org.springframework:spring-core"]


def test_parse_gradle_group_name_map_style(tmp_path):
    build = tmp_path / "build.gradle"
    build.write_text(
        """dependencies {
    implementation group: 'com.google.guava', name: 'guava', version: '30.0'
}
"""
    )
    assert parse_gradle(str(build)) == ["com.google.guava:guava"]


def test_collect_dependencies_dispatches_maven_vs_pypi_npm(tmp_path):
    pom = tmp_path / "pom.xml"
    pom.write_text("<project><dependencies></dependencies></project>")
    ecosystem, _ = collect_dependencies(str(pom))
    assert ecosystem == "maven"

    gradle = tmp_path / "build.gradle.kts"
    gradle.write_text("dependencies {}")
    ecosystem, _ = collect_dependencies(str(gradle))
    assert ecosystem == "maven"

    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.26.0\n")
    ecosystem, packages = collect_dependencies(str(req))
    assert ecosystem == "pypi_npm"
    assert packages == ["requests"]
