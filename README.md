# dsh-docker-compose-doctor

Zero-token Docker Compose security & reliability auditor: flags privileged:true or network_mode:host, mounting /var/run/docker.sock into app services, database ports bound publicly without 127.0.0.1, missing cap_drop:[ALL] / no-new-privileges, and unpinned :latest images, with a hardened compose generator.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `docker_compose_doctor_scan`: Scan docker-compose*.yml files for privileged/host networking, docker.sock mounts, public DB ports, missing cap_drop/no-new-privileges, and :latest image tags.
- `docker_compose_doctor_generate_service`: Generate hardened Docker Compose service block from 'service=api image=node:22.12-alpine port=3000 memLimit=512m'.

## Develop

```bash
npm run check
```

## License

MIT
