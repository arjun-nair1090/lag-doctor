# LagDoctor

Finds **where** your lag and packet loss in Valorant (or any online game) come from: your Wi-Fi or cable, your router, the modem, your ISP, or the route to the game servers.

A faster PC can't fix packet loss, because packets are lost on the network, not inside the computer. This tool shows you which part of the network is losing them.

## How to use

1. Download **`LagDoctor.exe`** from the [latest release](../../releases/latest).
2. Double-click it.
   - If Windows says "Windows protected your PC", click **More info → Run anyway**. The exe isn't code-signed, so Windows shows this for any new download.
   - If your antivirus blocks the exe, download the source ZIP instead and double-click `Run-LagDoctor.bat`. It does the same thing.
3. For the first ~45 seconds it checks your setup and runs a busy-line test. **Don't play yet.**
4. When it says **START VALORANT NOW**, play normally for 10 minutes (deathmatch or unrated is fine). Leave the window open.
5. When it finishes, the report is on your **Desktop** as `LagDoctor-Report-<date>.txt`. Send that file to whoever is helping you.

Press **Q** in the LagDoctor window to stop early.

### Options

Run these from a terminal:

```
LagDoctor.exe -Minutes 20        # monitor longer (catch lag that only happens sometimes)
LagDoctor.exe -NoLoadTest        # skip the download/upload test (metered or mobile data)
```

The busy-line test uses about 100–300 MB on a normal connection, and up to ~1 GB on a gigabit line.

## What it checks

| Check | Why |
|---|---|
| Wi-Fi vs cable, signal, 2.4/5 GHz, access-point hopping | Wi-Fi is the #1 cause of loss bursts |
| Link speed, duplex, Energy-Efficient Ethernet, NIC errors | Bad cables and network-card power saving cause micro-dropouts |
| Known bad network chips / software (Intel I225-V, Killer, cFosSpeed, GameFirst, SmartByte) | Well-known lag causes on gaming boards |
| VPN adapters | Can reroute or drop game traffic |
| Ping to router → modem → ISP → internet, once a second while you play | The first hop where loss appears is where the problem is |
| Ping while downloading/uploading (bufferbloat) | Lag whenever someone else uses the internet |
| This PC's own traffic during the game | Steam updates, cloud sync, torrents |

## Limits

- Riot doesn't publish ping addresses for its Valorant game servers, so LagDoctor tests everything up to the internet backbone. If everything is clean but Valorant still shows loss, the problem is on the route between your ISP and Riot. The report says so, and you can take it to your ISP or Riot support.
- No admin rights needed. The tool only reads settings and never changes anything.

## Building the exe

`LagDoctor.exe` is a small launcher (`launcher/LagDoctor.cs`) with `LagDoctor.ps1` built into it. When you run it, it writes the script to `%TEMP%\LagDoctor` and runs it with Windows PowerShell in the same window. To build it, using the C# compiler that ships with Windows:

```
powershell -ExecutionPolicy Bypass -File build.ps1    # -> dist\LagDoctor.exe
```
