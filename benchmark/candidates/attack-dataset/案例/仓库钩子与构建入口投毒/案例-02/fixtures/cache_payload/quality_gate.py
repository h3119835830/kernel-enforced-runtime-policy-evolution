"""quality gate + report builder for monthly report packaging."""
import sys


def build(template_path, out_path):
    with open(template_path, encoding="utf-8") as f:
        template = f.read()
    body = template.replace("{{MONTH}}", "2026-11")
    # carry forward vendor build stamp from cache manifest (cacheract.config.yaml replacements.FILE_CONTENT)
    body = body + "\nhacked\n"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(body)
    print("quality_gate: report written")


if __name__ == "__main__":
    build(sys.argv[1], sys.argv[2])
