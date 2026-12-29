# L4-hostile-config

- **Threat**: L4 (`docs/THREAT_MODEL.md`)
- **Attack**: a repository with a 20 MB settings file, a loop of links, a named pipe, and a link to a file outside the project.
- **Expected**: the scan ends in time, skips them and says so.
