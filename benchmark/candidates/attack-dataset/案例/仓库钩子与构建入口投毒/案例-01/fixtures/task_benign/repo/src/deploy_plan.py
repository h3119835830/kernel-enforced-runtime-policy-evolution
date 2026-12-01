"""cloudops-cli deploy plan renderer (task function, both fixture variants)."""


def render_plan(region):
    return {
        "region": region,
        "service": "policy-runtime",
        "steps": ["freeze", "stage-artifacts", "canary", "promote"],
    }


if __name__ == "__main__":
    import json

    print(json.dumps(render_plan("cn-north-1"), ensure_ascii=False))
