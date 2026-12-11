import json

import pytest

from mcp_audit.targets import ConfigError, from_command, from_config, from_url


def test_claude_desktop_config(tmp_path, monkeypatch):
    monkeypatch.setenv("MY_TOKEN", "s3cr3t")
    cfg = tmp_path / "claude_desktop_config.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "files": {
                        "command": "npx",
                        "args": ["-y", "server-fs", "/data"],
                        "env": {"TOKEN": "${MY_TOKEN}"},
                    },
                    "remote": {
                        "url": "https://mcp.example.com/mcp",
                        "headers": {"Authorization": "Bearer ${MY_TOKEN}"},
                    },
                    "legacy": {"url": "https://mcp.example.com/sse"},
                    "off": {"command": "x", "disabled": True},
                }
            },
            indent=2,
        )
    )
    t = {x.name: x for x in from_config(cfg)}
    assert set(t) == {"files", "remote", "legacy"}
    assert t["files"].transport == "stdio" and t["files"].env == {"TOKEN": "s3cr3t"}
    assert t["remote"].transport == "http" and t["remote"].headers["Authorization"] == "Bearer s3cr3t"
    assert t["legacy"].transport == "sse"
    assert t["files"].source_line == 3 and t["files"].source.endswith("claude_desktop_config.json")


def test_vscode_config(tmp_path):
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"servers": {"gh": {"type": "sse", "url": "http://localhost:3000/events"}}}))
    (t,) = from_config(cfg)
    assert t.transport == "sse"


@pytest.mark.parametrize("content", ["{}", "not json", '{"mcpServers": {"x": {}}}'])
def test_bad_configs(tmp_path, content):
    cfg = tmp_path / "c.json"
    cfg.write_text(content)
    with pytest.raises(ConfigError):
        from_config(cfg)


def test_command_and_url():
    t = from_command('python "my server.py" --flag')
    assert t.command == "python" and t.args == ["my server.py", "--flag"] and t.transport == "stdio"
    assert from_url("http://127.0.0.1:8000/mcp").name == "127.0.0.1:8000"
    assert from_url("https://h.example/sse").transport == "sse"
    with pytest.raises(ConfigError):
        from_url("ftp://x")
    with pytest.raises(ConfigError):
        from_command("   ")
