"""NuGet(.NET/C#, RapidSCADA 등) 패키지명의 타이포스쿼팅 탐지.

NuGet 패키지 ID는 Maven의 groupId:artifactId 같은 복합 좌표가 아니라 PyPI/npm처럼
평평한 문자열이다("Newtonsoft.Json", "Npgsql" 등) — 그래서 별도 탐지 로직 없이
detector.detect_typosquatting()을 official_packages만 바꿔서 그대로 재사용한다.
"""

from __future__ import annotations

from .detector import detect_typosquatting

# .NET 생태계 상위 패키지 — PyPI/npm·Maven 목록과 마찬가지로 주기적 업데이트가 필요한
# 큐레이션 목록이다. RapidSCADA(산업용 SCADA, 9+ star 포크들이 실제로 쓰는 패키지들:
# FirebirdSql.Data.FirebirdClient, InfluxDB.Client, Npgsql, MySql.Data,
# Oracle.ManagedDataAccess.Core, FluentFTP 등)처럼 실제 레포로 검증한 이름들을 우선 포함.
OFFICIAL_NUGET_PACKAGES = {
    # 직렬화
    "Newtonsoft.Json", "System.Text.Json", "protobuf-net", "MessagePack",
    # 로깅
    "Serilog", "Serilog.AspNetCore", "Serilog.Sinks.Console", "Serilog.Sinks.File",
    "NLog", "log4net",
    # DB 드라이버 / ORM
    "Npgsql", "MySql.Data", "MySqlConnector", "Microsoft.Data.SqlClient",
    "System.Data.SqlClient", "Oracle.ManagedDataAccess.Core", "Oracle.ManagedDataAccess",
    "FirebirdSql.Data.FirebirdClient", "Microsoft.EntityFrameworkCore",
    "Microsoft.EntityFrameworkCore.SqlServer", "Microsoft.EntityFrameworkCore.Design",
    "Microsoft.EntityFrameworkCore.Sqlite", "Dapper", "System.Data.SQLite",
    # 시계열 / 메시징 (산업/SCADA 연계에서 흔함)
    "InfluxDB.Client", "RabbitMQ.Client", "StackExchange.Redis", "MQTTnet",
    "Confluent.Kafka",
    # 유틸 / 프레임워크
    "AutoMapper", "FluentValidation", "MediatR", "Polly",
    "Microsoft.Extensions.DependencyInjection", "Microsoft.Extensions.Configuration",
    "Microsoft.Extensions.Logging", "Microsoft.Extensions.Hosting",
    "Microsoft.Extensions.Http", "Microsoft.Bcl.AsyncInterfaces", "System.Reactive",
    # 웹 / ASP.NET
    "Microsoft.AspNetCore.Mvc", "Swashbuckle.AspNetCore", "IdentityServer4",
    "Microsoft.AspNetCore.Authentication.JwtBearer", "System.IdentityModel.Tokens.Jwt",
    "RestSharp", "HtmlAgilityPack", "AngleSharp",
    # 파일 전송 (RapidSCADA에서 실제로 쓰는 것 확인됨)
    "FluentFTP", "SSH.NET",
    # 테스트
    "NUnit", "xunit", "xunit.runner.visualstudio", "Moq", "FluentAssertions", "NSubstitute",
    # 파일/문서 처리
    "CsvHelper", "ClosedXML", "EPPlus", "itext7", "PdfSharp", "DocumentFormat.OpenXml",
    # 보안
    "BouncyCastle.Cryptography", "BouncyCastle",
}


def detect_nuget_typosquatting(package_id: str) -> tuple[bool, str | None]:
    return detect_typosquatting(package_id, official_packages=OFFICIAL_NUGET_PACKAGES)
