# Official mcpelevator plugins

Install from **Settings → Plugins → Install from GitHub**. Enter `mcpelevator/official-plugins`, choose **Find plugins**, then select a plugin and **Stage for review**. Review its version, requested permissions and publisher before approving it.

| Plugin | Install manifest | Files used |
| --- | --- | --- |
| Cloudflare Tunnel and Access | [cloudflare/plugin.yml](cloudflare/plugin.yml) | The YAML defines setup, permissions and the controller. Its `worker` field loads [plugin.py](cloudflare/plugin.py). [Setup guide](cloudflare/README.md) |
| Client recipe | [client-recipe/plugin.yml](client-recipe/plugin.yml) | The YAML defines the endpoint URL and credential placeholder for Add to client. This plugin is entirely static. |

## Publish and update

Keep each plugin in a top-level folder. Give it one YAML descriptor with a unique name, namespace, three-part version, summary, license, support URL and SDK manifest. Reference a worker or skill guide by a path relative to that YAML. Other plugins in the repository can use their own version numbers.

To publish, merge the YAML and its referenced files into the default branch. To update a plugin, change the files and bump its version in the same change. Administrators can then use **Check for updates**. The running version stays active until they approve the new package. The community registry’s trust policy determines how published versions enter its directory. A trusted publisher only needs to merge the version here. [Community submission guide](https://github.com/mcpelevator/plugin-registry/blob/main/CONTRIBUTING.md)

## Local development

```sh
./pack cloudflare
./pack client-recipe
python3 -m unittest discover -s cloudflare/tests -v
```

The optional pack command creates `dist/<name>/plugin.mcpe.json` for an offline installation. Normal GitHub installation reads the YAML and referenced files directly.
