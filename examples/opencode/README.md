# OpenCode Example

A minimal abox instance configured for running [Open Code](https://opencode.ai/) in an isolated environment.

## Setup

```bash
cd examples/opencode
abox up
```

## Network Access

The allowlist covers OpenCode itself (`opencode.ai`), which also serves its built-in models and the model catalog it fetches from `models.opencode.ai`. To use another provider, add its API host:

```bash
abox allowlist add opencode api.anthropic.com
```

## Usage

```bash
abox ssh opencode
opencode  # Start OpenCode
```
