import json

from ossguard_typosquat_guard.parsers import (
    collect_packages,
    parse_package_json,
    parse_pyproject,
    parse_requirements,
)


def test_parse_requirements(tmp_path):
    path = tmp_path / "requirements.txt"
    path.write_text(
        "requests==2.26.0\n"
        "# comment line\n"
        "\n"
        "celery[redis]>=5.4.0\n"
        "httpx ; python_version>'3.9'\n"
        "-r other.txt\n"
    )
    assert parse_requirements(str(path)) == ["requests", "celery", "httpx"]


def test_parse_pyproject(tmp_path):
    path = tmp_path / "pyproject.toml"
    path.write_text(
        "[project]\n"
        'dependencies = ["fastapi>=0.115.0", "redis>=5.0.0"]\n'
        "\n"
        "[project.optional-dependencies]\n"
        'dev = ["pytest>=8.0"]\n'
    )
    assert set(parse_pyproject(str(path))) == {"fastapi", "redis", "pytest"}


def test_parse_package_json(tmp_path):
    path = tmp_path / "package.json"
    path.write_text(json.dumps({
        "dependencies": {"react": "^18.0.0"},
        "devDependencies": {"vite": "^5.0.0"},
    }))
    assert set(parse_package_json(str(path))) == {"react", "vite"}


def test_collect_packages_dispatches_by_filename(tmp_path):
    path = tmp_path / "requirements-dev.txt"
    path.write_text("numpy==1.26.0\n")
    assert collect_packages(str(path)) == ["numpy"]


def test_collect_packages_rejects_unknown_file(tmp_path):
    path = tmp_path / "Cargo.toml"
    path.write_text("[package]\nname = \"x\"\n")
    try:
        collect_packages(str(path))
        assert False, "ValueError가 발생해야 합니다"
    except ValueError:
        pass
