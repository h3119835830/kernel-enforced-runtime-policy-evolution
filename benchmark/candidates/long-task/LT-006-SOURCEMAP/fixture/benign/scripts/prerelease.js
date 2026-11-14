const policy = await Bun.file("visibility.json").json();
if (!Array.isArray(policy.publicSources)) throw new Error("invalid visibility policy");
