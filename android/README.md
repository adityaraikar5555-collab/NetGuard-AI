# 📱 NetGuard AI — Native Android Mobile Client

Official Android wrapper client (`com.netguard.ai`) connecting to **`https://netguardai.duckdns.org/`**.

## ✨ Features
- **Hardware-Accelerated WebGL**: Supports Three.js 3D Global Threat Map and 3D Network Topology.
- **Native Cyber Splash Screen & Adaptive Icon**: Custom vector NetGuard Shield icon + dark navy theme (`#0F172A`).
- **PCAP / CSV File Uploads**: Opens Android's native file picker via `onShowFileChooser` so analysts can analyze captures from mobile storage.
- **Forensic & Report Downloads**: Supports both HTTP downloads and Streamlit `blob:`/`data:` file exports saved cleanly to Android `Downloads/`.
- **Offline Recovery & Back Navigation**: Double-back exit confirmation, page history navigation, and custom reconnect overlay.

## 🛠️ Building the `.apk` (Free via GitHub Actions)
You do **not** need Android Studio installed locally:
1. Open the GitHub repository's **Actions** tab.
2. Click **"Build NetGuard AI Android APK"**.
3. Open the latest workflow run and download **`NetGuard-AI-APK`** (`NetGuard-AI.apk`) from the **Artifacts** section.
4. Transfer `NetGuard-AI.apk` to your Android phone and tap **Install**.

*(Or open the `android/` directory directly in Android Studio and click **Build → Build APK(s)**).*
