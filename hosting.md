### Hosting guide

#### Running the server

Linux:

1. Download latest release from https://github.com/Kethen/aemu_postoffice/releases
2. Extract release zip
3. Run `server_cpp/aemu_postoffice` in a terminal, make sure `config.json`, `game_db.json`, `banlist.json` and `social_filter.json` are next to `aemu_postoffice` in the same directory

Windows:

1. Download latest release from https://github.com/Kethen/aemu_postoffice/releases
2. Extract release zip
3. Run `server_cpp/aemu_postoffice.exe`, optionally in cmd, make sure `config.json`, `game_db.json`, `banlist.json` and `social_filter.json` are next to `aemu_postoffice.exe` in the same directory

MacOS/FreeBSD:

Build and run server following the instructions [here](/README.md#building-and-running)

#### Ports

By default, port `27312/tcp` and `27312/udp` are used for adhocctl, `27313/tcp` and `27313/udp` are used for relay, `8888/tcp` is used for the http status page. Please configure your firewall and/or http reverse proxy accordingly.

#### Configuring the server

- `config.json` next to `aemu_postoffice`/`aemu_postoffice.exe` is loaded on server start. See [here](/server_cpp/config.h) for explanations of each configuration item. Please note that by default **CHAT IS DISABLED**. Change `adhocctl_enable_chat` option to enable chat.

- `banlist.json` allows you to carry out ip based player banning on adhocctl, as well as silent chat muting. Muted players **DO NOT** get notified by the server that they are muted. It supports ipv4 & ipv6 addresses and network addresses. eg.

```
{
	"ban":[
		"127.0.0.1",
		"::ffff::127.0.0.1",
		"127.0.0.0/24",
		"::ffff::127.0.0.0/120"
	],
	"chat_mute":[
		"128.0.0.1",
		"::ffff::128.0.0.1",
		"128.0.0.0/24",
		"::ffff::128.0.0.0/120"
	]
}
```

- `social_filter.json` allows you to carry out basic text censorship. Nicknames and messages substring matching the provided strings will be substituted with * characters, caseless matching is only handled for ASCII characters. Censorship is not noticeable to players producing the censored strings, only to players receiving the strings. Game savefile based player names are not affected. eg.

```
{
	"censor_strings":[
		"eierschalensollbruchstellenverursacher"
	]
}
```

Means to use external text filtering engines might be provided in the future.

#### Customizing the http status page

- `http_assets` is statically served on http path `/assets`
- `http_assets/status.html` is served on http path `/` and can be customized/rewritten to your liking
- http path `/data.json` serves a server status json that is used by PPSSPP and the provided `http_assets/status.html` template
- http path `/metadata.json` serves server metadata without full status attached
- sample `data.json` is provided [here](/server_cpp/data.json.sample)
- sample `metadata.json` is provided [here](/server_cpp/metadata.json.sample)

#### Adding to crosslink & game name database

`game_db.json` next to `aemu_postoffice`/`aemu_postoffice.exe` contains crosslink and game name data entries, new data can be added to the file. If you are feeling generous, you can also PR your changes to https://github.com/Kethen/aemu_postoffice/blob/main/server_cpp/game_db.json , which will then be included in future releases.

#### Migrating crosslink database from standalone adhocctl server

A game database conversion script `server_cpp/db_convert.js` is provided with the release bundle from https://github.com/Kethen/aemu_postoffice/releases . The script requires nodejs to run.

Linux/FreeBSD:

```
# Install nodejs
# Ubuntu/Debian:
sudo apt install nodejs

# OpenSUSE
sudo zypper install nodejs

# Fedora
sudo dnf install nodejs

# FreeBSD
sudo pkg install node26


# convert the database, overwrite game_db.json came with with release
node db_convert.js <database.db input path> <game_db.json output path, overwritting the one from the release>
```

Windows/MacOS:

1. Install nodejs following https://nodejs.org/en/download
2. Run the following in a shell/cmd

```
node db_convert.js <database.db input path> <game_db.json output path, overwritting the one from the release>
```
