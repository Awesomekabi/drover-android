# Drover for Android

Android port of [Discord Drover](https://github.com/hdrover/discord-drover). Routes the Discord app through your proxy and fixes blocked voice chat. Other apps aren't affected.

> Built with Claude (Anthropic's AI). Unofficial, not affiliated with Discord.

## Setup

1. **[Download the APK](https://github.com/Awesomekabi/drover-android/releases/latest/download/drover-android.apk)** on your phone and install it (allow unknown sources if asked).
2. Open Drover and pick a mode:
   - **Proxy:** enter your proxy, e.g. `http://1.2.3.4:8080` or `socks5://user:pass@1.2.3.4:1080`
   - **Direct mode:** no proxy, just fixes voice chat
3. Tap **Start** and allow the VPN request.
4. Close Discord completely (swipe it away) and reopen it.

To turn it off, tap **Stop** and restart Discord.

## Troubleshooting

- **Won't start:** turn off any other VPN. Android allows only one at a time.
- **Discord won't connect:** check the Log at the bottom of the app. Your proxy address or login is probably wrong.
- **Voice still blocked:** set *Extra voice packet* to *None*, or switch between Proxy and Direct mode.
- **Update won't install:** uninstall the old version first.

Requires Android 8.0+.

## Credits

Based on [Discord Drover](https://github.com/hdrover/discord-drover) by hdrover. Android port by [Asim Ahmed](https://github.com/Awesomekabi).
