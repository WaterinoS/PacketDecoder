# Packet Decoder

**SA:MP Version:** 0.3.7  
**Project:** Packet Decoder for GTA:SAMP UDP Communication (Client → Server)  

---

## 📖 Description
Packet Decoder is a lightweight tool for analyzing and decoding **UDP communication** between **GTA: San Andreas Multiplayer (SA:MP)** clients and servers.  
It focuses on **Client → Server packets**, providing developers, modders, and security researchers with a way to better understand the SA:MP network protocol.

---

## 🚀 Features
- Decode SA:MP UDP packets sent from **client to server**  
- Show packets decrypted/original data

---

## 🛠️ Requirements
- C++17 (or newer) compiler  
- CMake (for building)  

---

## 📦 Installation & Build
```bash
git clone https://github.com/WaterinoS/PacketDecoder.git
cd PacketDecoder
mkdir build && cd build
cmake ..
make
