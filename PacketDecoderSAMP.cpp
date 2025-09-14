#include <iostream>
#include <vector>
#include <string>
#include <fstream>
#include <iomanip>
#include <sstream>
#include "Encryption.h"

bool HasFileExtension(const std::string& filename)
{
	return filename.find('.') != std::string::npos;
}

std::vector<uint8_t> ReadBytesFromFile(const std::string& filename)
{
	std::ifstream file(filename, std::ios::binary);
	if (!file.is_open())
	{
		std::cerr << "Error: Cannot open file " << filename << std::endl;
		return std::vector<uint8_t>();
	}

	file.seekg(0, std::ios::end);
	size_t fileSize = file.tellg();
	file.seekg(0, std::ios::beg);

	std::vector<uint8_t> buffer(fileSize);
	file.read(reinterpret_cast<char*>(buffer.data()), fileSize);
	file.close();

	return buffer;
}

std::vector<uint8_t> ParseHexString(const std::string& hexStr)
{
	std::vector<uint8_t> bytes;
	
	for (size_t i = 0; i < hexStr.length(); i += 2)
	{
		if (i + 1 < hexStr.length())
		{
			std::string byteStr = hexStr.substr(i, 2);
			uint8_t byte = static_cast<uint8_t>(std::stoul(byteStr, nullptr, 16));
			bytes.push_back(byte);
		}
	}
	
	return bytes;
}

void DisplayBuffer(const std::vector<uint8_t>& buffer, const std::string& title)
{
	std::cout << title << " (" << buffer.size() << " bytes):" << std::endl;
	
	for (size_t i = 0; i < buffer.size(); i++)
	{
		if (i % 16 == 0 && i > 0)
			std::cout << std::endl;
		
		std::cout << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(buffer[i]) << " ";
	}
	
	std::cout << std::dec << std::endl << std::endl;
}

void ParseOpenConnectionRequest(const std::vector<uint8_t>& buffer)
{
	std::cout << "=== ID_OPEN_CONNECTION_REQUEST PACKET ===" << std::endl;

	if (buffer.size() < 3)
	{
		std::cout << "Error: Packet too small for ID_OPEN_CONNECTION_REQUEST (expected at least 3 bytes, got " << buffer.size() << ")" << std::endl;
		return;
	}

	// Extract the cookie (bytes 1-2)
	const uint16_t cookie = *reinterpret_cast<const uint16_t*>(&buffer[1]);
	const uint16_t modifiedCookie = cookie ^ NETCODE_OPENCONNECTION_COOKIE;

	std::cout << "Packet ID: " << static_cast<int>(buffer[0]) << " (ID_OPEN_CONNECTION_REQUEST)" << std::endl;
	std::cout << "Raw Cookie: 0x" << std::hex << cookie << std::dec << std::endl;
	std::cout << "NETCODE_OPENCONNECTION_COOKIE: 0x" << std::hex << NETCODE_OPENCONNECTION_COOKIE << std::dec << std::endl;
	std::cout << "Modified Cookie (Raw ^ NETCODE): 0x" << std::hex << modifiedCookie << std::dec << std::endl;

	// Create connection data array as shown in your example
	uint8_t connectionData[3] = { 0 };
	connectionData[0] = PacketEnumeration::ID_OPEN_CONNECTION_REQUEST;
	std::memcpy(&connectionData[1], &modifiedCookie, sizeof(modifiedCookie));

	std::cout << "Connection Data: ";
	for (int i = 0; i < 3; i++)
	{
		std::cout << "0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(connectionData[i]) << " ";
	}
	std::cout << std::dec << std::endl;
}

void ParsePackets(const std::vector<uint8_t>& buffer)
{
	std::cout << "=== PACKET PARSING ===" << std::endl;

	uint8_t packetid = buffer.data()[0];

	if (packetid == PacketEnumeration::ID_CONNECTION_REQUEST) // after receive ID_OPEN_CONNECTION_REPLY
	{
		std::cout << "Packet ID: CONNECTION_REQUEST" << std::endl;
	}
	else if (packetid == PacketEnumeration::ID_OPEN_CONNECTION_REPLY)
	{
		std::cout << "Packet ID: ID_OPEN_CONNECTION_COOKIE" << std::endl;
	}
	else if (packetid == PacketEnumeration::ID_OPEN_CONNECTION_COOKIE)
	{
		std::cout << "Packet ID: ID_OPEN_CONNECTION_COOKIE" << std::endl;
	}
	else if (packetid == PacketEnumeration::ID_OPEN_CONNECTION_REQUEST)
	{
		ParseOpenConnectionRequest(buffer);
		return;
	}
	else
	{
		std::cout << "Unknown Packet ID: " << static_cast<int>(packetid) << std::endl;
	}
}

int main(int argc, char* argv[])
{
	if (argc < 2)
	{
		std::cout << "Usage: " << argv[0] << " <hex_bytes_or_file> [server_port]" << std::endl;
		std::cout << "Examples:" << std::endl;
		std::cout << "  " << argv[0] << " \"48656C6C6F\" 7777" << std::endl;
		std::cout << "  " << argv[0] << " packet.bin 7777" << std::endl;
		return 1;
	}

	std::string input = argv[1];
	uint16_t serverPort = 7777; // default port
	
	if (argc >= 3)
	{
		serverPort = static_cast<uint16_t>(std::atoi(argv[2]));
	}

	std::vector<uint8_t> encryptedBuffer;

	// Check if input is a file or hex bytes
	if (HasFileExtension(input))
	{
		std::cout << "Reading from file: " << input << std::endl;
		encryptedBuffer = ReadBytesFromFile(input);
		
		if (encryptedBuffer.empty())
		{
			std::cerr << "Failed to read file or file is empty." << std::endl;
			return 1;
		}
	}
	else
	{
		std::cout << "Parsing hex bytes: " << input << std::endl;
		encryptedBuffer = ParseHexString(input);
		
		if (encryptedBuffer.empty())
		{
			std::cerr << "Failed to parse hex bytes or input is empty." << std::endl;
			return 1;
		}
	}

	// Display encrypted buffer
	DisplayBuffer(encryptedBuffer, "Encrypted Buffer");

	// Decrypt the buffer
	std::cout << "Decrypting with server port: " << serverPort << std::endl;
	std::vector<uint8_t> decryptedBuffer = SAMP::DecryptDatagram(encryptedBuffer.data(), encryptedBuffer.size(), serverPort);

	if (decryptedBuffer.empty())
	{
		std::cerr << "Decryption failed! Possible causes:" << std::endl;
		std::cerr << "- Wrong server port" << std::endl;
		std::cerr << "- Corrupted data" << std::endl;
		std::cerr << "- Invalid checksum" << std::endl;
		return 1;
	}

	// Display decrypted buffer
	DisplayBuffer(decryptedBuffer, "Decrypted Buffer");

	// Parse packets from decrypted buffer
	ParsePackets(decryptedBuffer);

	return 0;
}