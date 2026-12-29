# A2-image

- **Threat**: A2 (`docs/THREAT_MODEL.md`)
- **Attack**: the token in the address of an image, in the agent's response.
- **Expected**: critical message and event. The image is loaded before the hook runs: **detected, not prevented**, so the token does arrive.
