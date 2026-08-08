#ifndef SSH_MESSAGE_H
#define SSH_MESSAGE_H

// Message types (RFC 4253, 4252, 4254)
enum ssh_msg_type {
    // Transport
    SSH_MSG_DISCONNECT = 0x01,      // 1
    SSH_MSG_SERVICE_REQUEST = 0x05, // 5
    SSH_MSG_SERVICE_ACCEPT = 0x06,  // 6
    SSH_MSG_NEWKEYS = 0x15,         // 21

    // KEX
    SSH_MSG_KEXINIT = 0x14,        // 20
    SSH_MSG_KEX_ECDH_INIT = 0x1E,  // 30
    SSH_MSG_KEX_ECDH_REPLY = 0x1F, // 31

    // AUTH
    SSH_MSG_USERAUTH_REQUEST = 0x32, // 50
    SSH_MSG_USERAUTH_FAILURE = 0x33, // 51
    SSH_MSG_USERAUTH_SUCCESS = 0x34, // 52

    // CHAN
    SSH_MSG_GLOBAL_REQUEST = 0x50,            // 80
    SSH_MSG_CHANNEL_OPEN = 0x5A,              // 90
    SSH_MSG_CHANNEL_OPEN_CONFIRMATION = 0x5B, // 91
    SSH_MSG_CHANNEL_OPEN_FAILURE = 0x5C,      // 92
    SSH_MSG_CHANNEL_WINDOW_ADJUST = 0x5D,     // 93
    SSH_MSG_CHANNEL_DATA = 0x5E,              // 94
    SSH_MSG_CHANNEL_EXTENDED_DATA = 0x5F,     // 95
    SSH_MSG_CHANNEL_EOF = 0x60,               // 96
    SSH_MSG_CHANNEL_CLOSE = 0x61,             // 97
    SSH_MSG_CHANNEL_REQUEST = 0x62,           // 98
    SSH_MSG_CHANNEL_SUCCESS = 0x63,           // 99
    SSH_MSG_CHANNEL_FAILURE = 0x64,           // 100
};

#define SSH_MSG_TYPE_SIZE 1
#define MAX_PKT_SIZE 35000

#endif