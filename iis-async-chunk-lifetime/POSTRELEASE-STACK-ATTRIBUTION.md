# Targeted post-release pBuffer stack attribution

This companion run replays the original Server 2022 TTD trace while watching the 23 payload ranges associated with the 224-chunk operations. The analyzer records a 128-byte native stack snapshot at every pBuffer access. This is diagnostic evidence only; it does not assert a vulnerability.
