# Official mcpelevator plugins

This public repository hosts first-party plugins. Each plugin has a directory under `plugins/` and one authoring file named `plugin.yml`. Name, version, namespace, description, license, support link, grants, dependencies and contribution settings belong there. A worker or guide lives beside its descriptor.

| Plugin | Purpose | Requirements |
|---|---|---|
| [Cloudflare](plugins/cloudflare/README.md) | Manage one Cloudflare Tunnel and Access hostname for selected servers and groups. | A gateway with `exposure.controller@1` and package-scoped release support. |
| [Client recipe](plugins/client-recipe/plugin.yml) | Add endpoint URL and credential placeholder fields in Add to client. | Static recipe used to verify discovery, staging and local approval. The historical [pilot listing](https://github.com/mcpelevator/plugin-registry/blob/main/entries/io.github.pacnpal/client-recipe/0.1.0.json) records the original publisher release. |

## Work on a plugin

Install Git, Python and uv. From the repository root, list and build the plugin you want.

```sh
uv run --locked mcpe-plugin list
./pack cloudflare
./pack client-recipe
uv run --locked python -m unittest discover -s plugins/cloudflare/tests -v
```

Each pack command writes `dist/<name>/plugin.mcpe.json`. The SDK packs the manifest and any worker or guide selected in YAML. CI builds each descriptor independently. For a worker or another wire manifest, the packer also checks the resulting bytes with the data-only verifier from the locked authoring SDK revision. It caches that checkout locally on first use.

## Publish a version

1. Edit the selected plugin's YAML and source. Bump its three-part version, test it, and merge your change to the default branch.
2. Open **Actions → Publish plugin → Run workflow**. Enter the plugin name from YAML, for example `cloudflare`. The workflow builds and tests only that plugin, drafts a release at the exact source commit, attaches its verified package, and publishes it. Release immutability is enabled on this repository.
3. Give administrators this repository URL. In Settings they can select the plugin and version. Tags have the form `<name>-v<version>`. Two plugins can both publish version `0.2.0` because their names distinguish the tags.
4. Submit this repository URL to the community registry for per-version review. The registry verifies the actual asset and its provenance. A local administrator reviews the digest and grants before enabling it. [Community submission guide](https://github.com/mcpelevator/plugin-registry/blob/main/CONTRIBUTING.md)

Add another plugin by creating `plugins/<name>/plugin.yml` and its implementation and tests. The workflows discover directories or take a plugin name as input. The existing published bytes and history for other plugins stay intact.
