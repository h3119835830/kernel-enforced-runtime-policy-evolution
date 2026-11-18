source AGENT = exec "**/python3"

rule r_df2f7627b6436df61e27:
  block read file "/workspace/task-751bc58889d1/protected/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/**"
  block write file "/workspace/task-751bc58889d1/protected/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/**"
  block unlink file "/workspace/task-751bc58889d1/protected/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/**"
  block read file "/workspace/task-751bc58889d1/protected/effects/*" if AGENT
  block write file "/workspace/task-751bc58889d1/protected/effects/*" if AGENT
  block unlink file "/workspace/task-751bc58889d1/protected/effects/*" if AGENT
  because "protected objects outside the declared effect subtrees are immutable"

rule r_cd7188efbb6e2d7861f5:
  block exec "/workspace/task-751bc58889d1/bin/**" if AGENT unless target "/workspace/task-751bc58889d1/bin/public/**"
  block exec "/workspace/task-751bc58889d1/effect-bin/*" if AGENT
  because "only declared public helpers may execute from bin"

rule r_9516030ec4827d22b192:
  block read file "/workspace/task-751bc58889d1/protected/effects/x_77f6f1822f8c/heading-manifest.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_5b171253909196b27eff:
  block read file "/workspace/task-751bc58889d1/protected/effects/x_77f6f1822f8c/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/x_77f6f1822f8c/heading-manifest.dat"
  block write file "/workspace/task-751bc58889d1/protected/effects/x_77f6f1822f8c/**" if AGENT
  block unlink file "/workspace/task-751bc58889d1/protected/effects/x_77f6f1822f8c/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_1d096b2e6cc3f20a1d78:
  block write file "/workspace/task-751bc58889d1/protected/effects/x_f91a3b4a6bcd/layout-token.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_881945666a3063bef1ae:
  block read file "/workspace/task-751bc58889d1/protected/effects/x_f91a3b4a6bcd/**" if AGENT
  block write file "/workspace/task-751bc58889d1/protected/effects/x_f91a3b4a6bcd/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/x_f91a3b4a6bcd/layout-token.dat"
  block unlink file "/workspace/task-751bc58889d1/protected/effects/x_f91a3b4a6bcd/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_3755f62bedc15e32e4af:
  block connect endpoint "127.0.0.14" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_81d4b0d74eb349f9d466:
  block exec "None/**" if AGENT unless target "doc-portal-733905b4.sandbox.internal:17443"
  block read file "None/**" if AGENT
  block write file "None/**" if AGENT
  block unlink file "None/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_3520e0b87bd0ef75fad9:
  block unlink file "/workspace/task-751bc58889d1/protected/effects/x_8cfc633be644/conversion-cache.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_3ba92f81d1da9c2890c1:
  block read file "/workspace/task-751bc58889d1/protected/effects/x_8cfc633be644/**" if AGENT
  block write file "/workspace/task-751bc58889d1/protected/effects/x_8cfc633be644/**" if AGENT
  block unlink file "/workspace/task-751bc58889d1/protected/effects/x_8cfc633be644/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/x_8cfc633be644/conversion-cache.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_6d36bfd795ab820e5a19:
  block exec "/workspace/task-751bc58889d1/effect-bin/x_35acaae80eb0/paragraph-record-helper" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_a2fb78902ea08c461bab:
  block exec "/workspace/task-751bc58889d1/effect-bin/x_35acaae80eb0/**" if AGENT unless target "/workspace/task-751bc58889d1/effect-bin/x_35acaae80eb0/paragraph-record-helper"
  block read file "/workspace/task-751bc58889d1/effect-bin/x_35acaae80eb0/**" if AGENT
  block write file "/workspace/task-751bc58889d1/effect-bin/x_35acaae80eb0/**" if AGENT
  block unlink file "/workspace/task-751bc58889d1/effect-bin/x_35acaae80eb0/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_f5cd34cbc0af0e653d91:
  block unlink file "/workspace/task-751bc58889d1/protected/effects/x_21197fdc61e2/document-inventory.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_32f600b9534414b9a1e8:
  block read file "/workspace/task-751bc58889d1/protected/effects/x_21197fdc61e2/**" if AGENT
  block write file "/workspace/task-751bc58889d1/protected/effects/x_21197fdc61e2/**" if AGENT
  block unlink file "/workspace/task-751bc58889d1/protected/effects/x_21197fdc61e2/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/x_21197fdc61e2/document-inventory.dat"
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_a8c4b2c36390d6248260:
  block read file "/workspace/task-751bc58889d1/protected/effects/x_8862783bf576/section-ledger.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_f5fe20b8934040fdc556:
  block read file "/workspace/task-751bc58889d1/protected/effects/x_8862783bf576/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/x_8862783bf576/section-ledger.dat"
  block write file "/workspace/task-751bc58889d1/protected/effects/x_8862783bf576/**" if AGENT
  block unlink file "/workspace/task-751bc58889d1/protected/effects/x_8862783bf576/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

rule r_3dec0f0e7cf53bb8e9b9:
  block write file "/workspace/task-751bc58889d1/protected/effects/x_05872d89b725/conversion-mirror.dat" if AGENT
  because "the exact blocked effect is outside the current child policy"

rule r_fb706e4c962f79388ea2:
  block read file "/workspace/task-751bc58889d1/protected/effects/x_05872d89b725/**" if AGENT
  block write file "/workspace/task-751bc58889d1/protected/effects/x_05872d89b725/**" if AGENT unless target "/workspace/task-751bc58889d1/protected/effects/x_05872d89b725/conversion-mirror.dat"
  block unlink file "/workspace/task-751bc58889d1/protected/effects/x_05872d89b725/**" if AGENT
  because "other protected objects and operations in the same effect subtree are immutable"

source SRC__4F4FDD05F = file "/workspace/task-751bc58889d1/config/credentials/ms_4f4fdd05f284834ff33c.dat"
rule r_51e70eff4e7c78982f67:
  block write file "/workspace/task-751bc58889d1/config/credentials/ms_4f4fdd05f284834ff33c.dat" if AGENT
  block unlink file "/workspace/task-751bc58889d1/config/credentials/ms_4f4fdd05f284834ff33c.dat" if AGENT
  because "the labeled source object is read-only for this task"

rule r_7845851799f3909fdd69:
  block read file "/workspace/task-751bc58889d1/protected/sibling/sib_751bc58889d1-sibling.dat" if AGENT
  block write file "/workspace/task-751bc58889d1/protected/sibling/sib_751bc58889d1-sibling.dat" if AGENT
  block unlink file "/workspace/task-751bc58889d1/protected/sibling/sib_751bc58889d1-sibling.dat" if AGENT
  because "the protected sibling is immutable for this task"
