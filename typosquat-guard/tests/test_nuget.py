from ossguard_typosquat_guard.nuget import detect_nuget_typosquatting
from ossguard_typosquat_guard.parsers import collect_dependencies, parse_csproj, parse_packages_config


def test_official_package_is_not_flagged():
    is_typo, _ = detect_nuget_typosquatting("Newtonsoft.Json")
    assert is_typo is False


def test_typo_is_detected():
    is_typo, official = detect_nuget_typosquatting("Newtonsoft.Jsonn")
    assert is_typo is True
    assert official == "Newtonsoft.Json"


def test_unrelated_package_is_not_flagged():
    is_typo, _ = detect_nuget_typosquatting("MyCompany.Internal.Utils")
    assert is_typo is False


def test_parse_csproj_reads_package_references(tmp_path):
    # RapidSCADA(DrvDbImportPlus.Logic.csproj)의 실제 형태를 그대로 옮긴 표본.
    csproj = tmp_path / "DrvDbImportPlus.Logic.csproj"
    csproj.write_text(
        """<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="FirebirdSql.Data.FirebirdClient" Version="10.3.2" />
    <PackageReference Include="InfluxDB.Client" Version="5.0.0" />
  </ItemGroup>
  <ItemGroup>
    <Reference Include="ScadaCommCommon">
      <HintPath>..\\Libraries\\ScadaCommCommon.dll</HintPath>
    </Reference>
  </ItemGroup>
</Project>
"""
    )
    names = parse_csproj(str(csproj))
    assert names == ["FirebirdSql.Data.FirebirdClient", "InfluxDB.Client"]
    # 로컬 DLL 참조(<Reference>)는 NuGet 패키지가 아니므로 섞여 들어가면 안 된다.
    assert "ScadaCommCommon" not in names


def test_parse_csproj_handles_update_attribute(tmp_path):
    csproj = tmp_path / "App.csproj"
    csproj.write_text(
        """<Project>
  <ItemGroup>
    <PackageReference Update="Newtonsoft.Json" Version="13.0.3" />
  </ItemGroup>
</Project>
"""
    )
    assert parse_csproj(str(csproj)) == ["Newtonsoft.Json"]


def test_parse_packages_config(tmp_path):
    path = tmp_path / "packages.config"
    path.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<packages>
  <package id="Newtonsoft.Json" version="13.0.1" targetFramework="net472" />
  <package id="log4net" version="2.0.15" targetFramework="net472" />
</packages>
"""
    )
    assert parse_packages_config(str(path)) == ["Newtonsoft.Json", "log4net"]


def test_collect_dependencies_dispatches_nuget(tmp_path):
    csproj = tmp_path / "App.csproj"
    csproj.write_text("<Project><ItemGroup></ItemGroup></Project>")
    ecosystem, _ = collect_dependencies(str(csproj))
    assert ecosystem == "nuget"

    legacy = tmp_path / "packages.config"
    legacy.write_text("<packages></packages>")
    ecosystem, _ = collect_dependencies(str(legacy))
    assert ecosystem == "nuget"
