# Changelog

## 0.1.0
<sub>2026-12-28</sub>

- [#44](https://github.com/Saeris/cumulus/pull/44)  *(minor)* Thanks [@Saeris](https://github.com/Saeris)!
  The first release. `@saeris/cumulus` is a group host for Atmosphere Groups on Cloudflare Workers and Durable Objects, following the reference host at v0.16.0, as a package a project of your own installs: `yarn dlx @saeris/cumulus init` makes that project, and its `cumulus` command makes a host's keys (`keys new`), puts it up and checks that it answers, going back to the version before where a later one doesn't (`deploy`), and says what a host runs and whether a newer release is out (`status`). Builds and deploys with Cloudflare's `cf`. No host has been deployed to Cloudflare with it yet: [Deploying](https://github.com/Saeris/cumulus/blob/main/docs/deploying.md) says what has been tried and what hasn't.
