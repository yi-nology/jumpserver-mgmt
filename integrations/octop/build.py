#!/usr/bin/env python3
"""把本仓的 skills/ 组装成 Octop 的 skill 插件 + 专家包 + 私有市场素材。

产物（默认 ./bin/octop-market/）：
  octop/market/plugins/jumpserver-ops/1.0.0/jumpserver-ops-1.0.0.zip
  octop/market/experts/jumpserver-ops/1.0.0/jumpserver-ops-1.0.0.zip
  api/market/plugins
  api/market/experts
  stage/plugin-jumpserver-ops/   # CLI 安装用的插件目录（octop plugin install 收目录，不收 zip）

专家包会尽量带上执行面的 skills/jms-exec-ops：
  --exec-skills 指定路径；默认找同级的 ../jumpserver-exec/skills。
  找不到时只带管理面的三个技能，并打印警告。

用法：
  python3 integrations/octop/build.py --download-origin "$OCTOP_MARKET_REMOTE_ORIGIN"
  python3 integrations/octop/build.py --download-origin http://download.internal:9001
"""
from __future__ import annotations

import argparse
import json
import shutil
import zipfile
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
INTEG = ROOT / "integrations" / "octop"
PLUGIN_SRC = INTEG / "plugin"
EXPERT_SRC = INTEG / "expert"
SKILLS = ROOT / "skills"
DEFAULT_EXEC_SKILLS = ROOT.parent / "jumpserver-exec" / "skills"
DEFAULT_DOWNLOAD_ORIGIN = "http://127.0.0.1:9000"
MAX_ENTRIES = 2000
MAX_UNCOMPRESSED = 64 * 1024 * 1024
MAX_MEMBER = 64 * 1024 * 1024
MAX_ZIP = 32 * 1024 * 1024  # 专家市场 32MiB、插件市场 64MiB；取保守值
MAX_RATIO = 100  # 单成员解压后 >1MiB 时，解压/压缩比不得超过 100
IGNORE = shutil.ignore_patterns("__pycache__", ".DS_Store")


def parse_manifest(path: Path) -> dict[str, str]:
    """只解析 plugin.yaml 的顶层 key: value（不引入 PyYAML）。"""
    data: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        data[key.strip()] = value.strip().strip('"').strip("'")
    return data


def read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_plugin(manifest: dict[str, str], plugin_dir: Path) -> None:
    for key in ("id", "version"):
        if not manifest.get(key):
            raise SystemExit(f"plugin.yaml 缺 {key}")
    if manifest.get("kind") != "skill":
        raise SystemExit("plugin.yaml 的 kind 必须是 skill")
    entry = manifest.get("entry", "main.py")
    if not (plugin_dir / entry).is_file():
        raise SystemExit(f"plugin.yaml 的 entry 不存在：{entry}")


def assert_no_symlinks(root: Path) -> None:
    """符号链接在 copytree 里会被跟随；必须在复制前拒绝（否则链到仓外的内容会进 zip）。"""
    for path in root.rglob("*"):
        if path.is_symlink():
            raise SystemExit(f"拒绝符号链接：{path}")


def copy_skills(dest: Path, exec_skills: Path | None) -> list[str]:
    assert_no_symlinks(SKILLS)
    dest.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    for skill_md in sorted(SKILLS.glob("*/SKILL.md")):
        assert_no_symlinks(skill_md.parent)
        shutil.copytree(skill_md.parent, dest / skill_md.parent.name, symlinks=True, ignore=IGNORE)
        names.append(skill_md.parent.name)
    if exec_skills is None:
        return sorted(names)
    exec_md = exec_skills / "jms-exec-ops" / "SKILL.md"
    if exec_md.is_file():
        assert_no_symlinks(exec_md.parent)
        shutil.copytree(exec_md.parent, dest / "jms-exec-ops", symlinks=True, ignore=IGNORE)
        names.append("jms-exec-ops")
    else:
        print(f"⚠️ 没找到 {exec_md}，专家包里不含执行面技能")
    return sorted(names)


def make_zip(stage_dir: Path, zip_path: Path) -> tuple[int, int]:
    zip_path.parent.mkdir(parents=True, exist_ok=True)
    entries = 0
    total = 0
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(stage_dir.rglob("*")):
            if path.is_symlink():
                raise SystemExit(f"拒绝符号链接：{path}")
            if path.is_dir():
                continue
            size = path.stat().st_size
            if size > MAX_MEMBER:
                raise SystemExit(f"成员超过 64 MiB：{path}")
            zf.write(path, path.relative_to(stage_dir).as_posix())
            entries += 1
            total += size
    if entries > MAX_ENTRIES:
        raise SystemExit(f"成员数 {entries} 超过 {MAX_ENTRIES}")
    if total > MAX_UNCOMPRESSED:
        raise SystemExit(f"解压后 {total} 字节超过 64 MiB")
    if zip_path.stat().st_size > MAX_ZIP:
        raise SystemExit("压缩包超过 32 MiB")
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.file_size > 1024 * 1024 and info.compress_size:
                if info.file_size / info.compress_size > MAX_RATIO:
                    raise SystemExit(f"压缩比超过 {MAX_RATIO}：{info.filename}")
    return entries, total


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _merge_item(path: Path, item: dict, key: str) -> None:
    """同一市场根目录可能同时挂两个 plane：按 id/slug 合并，别覆盖先构建的条目。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    items: list[dict] = []
    if path.is_file():
        try:
            existing = json.loads(path.read_text(encoding="utf-8"))
            items = [
                i for i in existing["data"]["items"]
                if isinstance(i, dict) and i.get(key) != item[key]
            ]
        except (ValueError, KeyError, TypeError):
            items = []
    items.append(item)
    payload = {"success": True, "data": {"items": items}}
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def write_plugin_catalog(out: Path, manifest: dict[str, str], download_origin: str) -> Path:
    slug, version = manifest["id"], manifest["version"]
    url = f"{download_origin.rstrip('/')}/octop/market/plugins/{slug}/{version}/{slug}-{version}.zip"
    item = {
        "id": slug,
        "version": version,
        "name": {"zh": manifest.get("name", slug), "en": "JumpServer bastion ops"},
        "description": {
            "zh": manifest.get("description", ""),
            "en": "Skill plugin: operating the JumpServer bastion",
        },
        "kind": "skill",
        "icon": manifest.get("icon", "🛡️"),
        "group": "ops",
        "requires": [],
        "download_url": url,
        "updated_at": _now(),
    }
    path = out / "api" / "market" / "plugins"
    _merge_item(path, item, "id")
    return path


def write_expert_catalog(
    out: Path,
    manifest: dict,
    skills: list[str],
    soul: str,
    download_origin: str,
) -> Path:
    slug, version = manifest["id"], manifest["version"]
    url = f"{download_origin.rstrip('/')}/octop/market/experts/{slug}/{version}/{slug}-{version}.zip"
    item = {
        "id": slug,
        "slug": slug,
        "label": manifest["label"],
        "description": manifest["description"],
        "welcome_message": manifest.get("welcome_message", {}),
        "scene": manifest.get("scene", "tech"),
        "sub_scene": "",
        "icon_name": manifest.get("icon_name", "server"),
        "color": manifest.get("color", "#1f6feb"),
        "skill_slugs": skills,
        "skill_count": len(skills),
        "content": {"zh": soul, "en": soul},
        "quick_prompts": manifest.get("quick_prompts", []),
        "task_examples": manifest.get("task_examples", {}),
        "download_url": url,
        "updated_at": _now(),
    }
    path = out / "api" / "market" / "experts"
    _merge_item(path, item, "slug")
    return path


def build_plugin(out: Path, download_origin: str) -> tuple[str, Path, Path]:
    assert_no_symlinks(PLUGIN_SRC)
    manifest = parse_manifest(PLUGIN_SRC / "plugin.yaml")
    validate_plugin(manifest, PLUGIN_SRC)
    stage_dir = out / "stage" / f"plugin-{manifest['id']}"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True)
    shutil.copy2(PLUGIN_SRC / "plugin.yaml", stage_dir / "plugin.yaml")
    entry = manifest.get("entry", "main.py")
    shutil.copy2(PLUGIN_SRC / entry, stage_dir / entry)
    skills = copy_skills(stage_dir / "skills", None)
    slug, version = manifest["id"], manifest["version"]
    zip_path = out / "octop" / "market" / "plugins" / slug / version / f"{slug}-{version}.zip"
    make_zip(stage_dir, zip_path)
    catalog = write_plugin_catalog(out, manifest, download_origin)
    print(f"插件：{slug} {version}（kind=skill）")
    print(f"技能：{', '.join(skills)}")
    print(f"CLI 目录：{stage_dir}")
    print(f"插件 ZIP：{zip_path}")
    print(f"目录响应：{catalog}")
    return slug, stage_dir, zip_path


def build_expert(
    out: Path, download_origin: str, exec_skills: Path | None
) -> tuple[str, Path]:
    assert_no_symlinks(EXPERT_SRC)
    manifest = read_json(EXPERT_SRC / "manifest.json")
    for key in ("id", "version", "label", "description"):
        if not manifest.get(key):
            raise SystemExit(f"expert/manifest.json 缺 {key}")
    stage_dir = out / "stage" / f"expert-{manifest['id']}"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True)
    for name in ("manifest.json", "SOUL.md", "IDENTITY.md", "USER.md"):
        src = EXPERT_SRC / name
        if not src.is_file():
            raise SystemExit(f"专家包缺 {name}")
        shutil.copy2(src, stage_dir / name)
    for rel in manifest.get("prompt_files", []):
        if not (stage_dir / rel).is_file():
            raise SystemExit(f"prompt_files 里的 {rel} 不存在")
    skills = copy_skills(stage_dir / "skills", exec_skills)
    soul = (stage_dir / "SOUL.md").read_text(encoding="utf-8")
    slug, version = manifest["id"], manifest["version"]
    zip_path = out / "octop" / "market" / "experts" / slug / version / f"{slug}-{version}.zip"
    make_zip(stage_dir, zip_path)
    catalog = write_expert_catalog(out, manifest, skills, soul, download_origin)
    print(f"专家：{slug} {version}")
    print(f"技能：{', '.join(skills)}")
    print(f"专家 ZIP：{zip_path}")
    print(f"目录响应：{catalog}")
    return slug, zip_path


def main() -> None:
    parser = argparse.ArgumentParser(description="构建 Octop 插件/专家包与私有市场素材")
    parser.add_argument(
        "--download-origin",
        default=DEFAULT_DOWNLOAD_ORIGIN,
        help="安装包源站（协议+主机+端口，不带路径；对应 OCTOP_MARKET_REMOTE_ORIGIN）",
    )
    parser.add_argument("--out", default=str(ROOT / "bin" / "octop-market"), help="产物根目录")
    parser.add_argument("--exec-skills", default=str(DEFAULT_EXEC_SKILLS), help="执行面 skills/ 路径")
    parser.add_argument("--no-exec-skills", action="store_true", help="专家包里不带执行面技能")
    args = parser.parse_args()

    out = Path(args.out)
    exec_skills = None if args.no_exec_skills else Path(args.exec_skills)
    plugin_slug, plugin_stage, plugin_zip = build_plugin(out, args.download_origin)
    expert_slug, expert_zip = build_expert(out, args.download_origin, exec_skills)
    print()
    print(f"CLI 装插件：octop plugin install {plugin_stage}")
    print("            octop plugin reload")
    print(f"控制台装插件：插件管理 → 从本地 ZIP 安装 → {plugin_zip}")
    print(f"私市专家包：{expert_zip}（放进专家市场目录，目录响应见 api/market/experts）")
    print(f"（{plugin_slug} / {expert_slug}）")


if __name__ == "__main__":
    main()
