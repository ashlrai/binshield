export const WORKFLOW_TEMPLATE = (failOn: string) => `# BinShield — binary supply-chain security
# Scaffolded by: binshield init
# Docs: https://binshield.dev/docs/github-actions

name: BinShield Security Scan

on:
  push:
    branches: [ main, master ]
  pull_request:
    branches: [ main, master ]

permissions:
  contents: read

jobs:
  binshield:
    name: Supply-chain audit
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run BinShield audit
        uses: ashlrai/binshield/apps/github-action@v1
        with:
          fail-on: ${failOn}
          api-key: \${{ secrets.BINSHIELD_API_KEY }}
`;
