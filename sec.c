#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "consts.h"
#include "io.h"
#include "security.h"


#define MIN(a, b) (a < b) ? a : b
static inline void print_tlv(uint8_t* buffer, size_t len) {
    uint8_t* buf = buffer;

    while (buf - buffer < len) {
        uint8_t type = *buf;
        fprintf(stderr, "Type: 0x%02x\n", type);
        buf += 1;
        if (buf - buffer >= len)
            return;

        uint16_t length = ntohs(*((uint16_t*) buf));
        buf += 2;
        fprintf(stderr, "Length: %hu\n", length);

        if (type == CLIENT_HELLO || type == SERVER_HELLO ||
            type == KEY_EXCHANGE_REQUEST || type == FINISHED ||
            type == CERTIFICATE || type == DATA)
            continue;
        else {
            uint16_t min_length = MIN(len - (buf - buffer), length);
            print_hex(buf, min_length);
            buf += min_length;
        }
    }
}







int state_sec = 0;              // Current state for handshake
uint8_t nonce[NONCE_SIZE];      // Store generated nonce to verify signature
uint8_t peer_nonce[NONCE_SIZE]; // Store peer's nonce to sign

void init_sec(int initial_state) {
    state_sec = initial_state;
    init_io();

    if (state_sec == CLIENT_CLIENT_HELLO_SEND) { 
        generate_private_key(); 
        derive_public_key(); 
        derive_self_signed_certificate(); 
        load_ca_public_key("ca_public_key.bin"); 
    } else if (state_sec == SERVER_CLIENT_HELLO_AWAIT) { 
        load_certificate("server_cert.bin"); 
        load_private_key("server_key.bin"); 
        derive_public_key(); 
    }
    generate_nonce(nonce, NONCE_SIZE); 
}

ssize_t input_sec(uint8_t* buf, size_t max_length) {
    // This passes it directly to standard input (working like Project 1)
    //return input_io(buf, max_length);
    uint16_t length;
    switch (state_sec) {
    case CLIENT_CLIENT_HELLO_SEND: {
        print("SEND CLIENT HELLO");

        /* Insert Client Hello sending logic here */
        buf[0] = CLIENT_HELLO;
        length = NONCE_SIZE + 3;  // Length to store
        buf[1] = (length >> 8) & 0xFF;  // High byte
        buf[2] = length & 0xFF;         // Low byte
        buf[3] = NONCE_CLIENT_HELLO;
        length = NONCE_SIZE;  // Length to store
        buf[4] = (length >> 8) & 0xFF;  // High byte
        buf[5] = length & 0xFF;         // Low byte
        memcpy(buf + 6, nonce, NONCE_SIZE);

        state_sec = CLIENT_SERVER_HELLO_AWAIT;
        return NONCE_SIZE + 3 + 3;
    }
    case SERVER_SERVER_HELLO_SEND: {
        print("SEND SERVER HELLO");

        /* Insert Server Hello sending logic here */
        buf[0] = SERVER_HELLO;

        //Server Nonce
        buf[3] = NONCE_SERVER_HELLO;
        length = NONCE_SIZE;  // Length to store
        buf[4] = (length >> 8) & 0xFF;  // High byte
        buf[5] = length & 0xFF;         // Low byte
        memcpy(buf+6, nonce, NONCE_SIZE);
        int curr_index = 6 + NONCE_SIZE;

        //Certificate
        memcpy(buf + curr_index, certificate, cert_size);
        curr_index += cert_size;

        //Nonce Signature
        buf[curr_index] = NONCE_SIGNATURE_SERVER_HELLO;
        //uint8_t* nonce_signature;
        length = sign(peer_nonce, NONCE_SIZE, buf + curr_index + 3);
        buf[curr_index + 1] = (length >> 8) & 0xFF; //curr_index += 1;// High byte 
        buf[curr_index + 2] = length & 0xFF; //curr_index += 1;   // Low byte
        //memcpy(buf + curr_index, nonce_signature, length);

        //Add length
        length = (NONCE_SIZE + 3) + cert_size + (length + 3);  // Length to store
        buf[1] = (length >> 8) & 0xFF;  // High byte
        buf[2] = length & 0xFF;         // Low byte

        state_sec = SERVER_KEY_EXCHANGE_REQUEST_AWAIT;
        return length + 3;
    }
    case CLIENT_KEY_EXCHANGE_REQUEST_SEND: {
        print("SEND KEY EXCHANGE REQUEST");

        /* Insert Key Exchange Request sending logic here */

        buf[0] = KEY_EXCHANGE_REQUEST;

        memcpy(buf + 3, certificate, cert_size);

        //uint8_t* nonce_signature;
        length = sign(peer_nonce, NONCE_SIZE, buf + 3 + cert_size + 3);

        buf[3 + cert_size] = NONCE_SIGNATURE_KEY_EXCHANGE_REQUEST;
        buf[3 + cert_size + 1] = (length >> 8) & 0xFF; // High byte 
        buf[3 + cert_size + 2] = length & 0xFF;  // Low byte

        //memcpy(buf + 3 + cert_size + 3, nonce_signature, length);

        //Insert final length in buf[1] and buf[2]

        length = cert_size + 3 + length;
        buf[1] = (length >> 8) & 0xFF; // High byte 
        buf[2] = length & 0xFF;  // Low byte

        print_tlv(buf, length + 3);
        state_sec = CLIENT_FINISHED_AWAIT;
        return length + 3;
    }
    case SERVER_FINISHED_SEND: {
        print("SEND FINISHED");

        /* Insert Finished sending logic here */
        buf[0] = FINISHED;
        buf[1] = 0;
        buf[2] = 0;


        state_sec = DATA_STATE;
        return 3;
    }
    case DATA_STATE: {
        /* Insert Data sending logic here */

        // PT refers to the amount you read from stdin in bytes
        // CT refers to the resulting ciphertext size
        // fprintf(stderr, "SEND DATA PT %ld CT %lu\n", stdin_size, cip_size);

        int MAX_READ_BUFFER_SIZE = 943;
        uint8_t *read_buffer = malloc(MAX_READ_BUFFER_SIZE);
        ssize_t bytes_read = input_io(read_buffer, MAX_READ_BUFFER_SIZE);

        
        //DATA HEADER
        buf[0] = DATA;

        //INITIALIZATION TLV
        buf[3] = INITIALIZATION_VECTOR;
        length = IV_SIZE;
        buf[4] = (length >> 8) & 0xFF; // High byte 
        buf[5] = length & 0xFF;  // Low byte
        uint8_t *IV = buf + 6;
        int curr_ind = 6 + IV_SIZE;

        //CIPHERTEXT TLV
        buf[curr_ind] = CIPHERTEXT;
        uint8_t *ciphertext = buf + curr_ind + 3;
        length = encrypt_data(read_buffer, bytes_read, IV, ciphertext);
        buf[curr_ind + 1] = (length >> 8) & 0xFF; // High byte 
        buf[curr_ind + 2] = length & 0xFF;  // Low byte
        curr_ind += 3;
        curr_ind += length;
        int IV_cipher_size = IV_SIZE + length;


        //MAC
        buf[curr_ind] = MESSAGE_AUTHENTICATION_CODE;
        uint8_t* IV_cipher_data = malloc(IV_cipher_size);
        memcpy(IV_cipher_data, IV, IV_SIZE);
        IV_cipher_data += IV_SIZE;
        memcpy(IV_cipher_data, ciphertext, length);
        IV_cipher_data -= IV_SIZE;
        hmac(IV_cipher_data, IV_cipher_size, buf + curr_ind + 3);
        length = MAC_SIZE;
        buf[curr_ind + 1] = (length >> 8) & 0xFF; // High byte 
        buf[curr_ind + 2] = length & 0xFF;  // Low byte

        //LENGTH OF FULL PACKET
        length = curr_ind + 3 + MAC_SIZE;
        buf[1] = (length >> 8) & 0xFF; // High byte 
        buf[2] = length & 0xFF;  // Low byte
        print_tlv(buf, max_length);
        return length + 3;
    }
    default:
        return 0;
    }
}

void output_sec(uint8_t* buf, size_t length) {
    // This passes it directly to standard output (working like Project 1)
    //return output_io(buf, length);

    switch (state_sec) {
    case SERVER_CLIENT_HELLO_AWAIT: {
        if (*buf != CLIENT_HELLO)
            exit(4);

        print("RECV CLIENT HELLO");
        print_tlv(buf, length);
        /* Insert Client Hello receiving logic here */
        //Sign Client Nonce with private key
        memcpy(peer_nonce, buf + 6, NONCE_SIZE);
        state_sec = SERVER_SERVER_HELLO_SEND;
        break;
    }
    case CLIENT_SERVER_HELLO_AWAIT: {
        if (*buf != SERVER_HELLO)
            exit(4);

        print("RECV SERVER HELLO");
        print_tlv(buf, length);
        
        buf += 3;
        if (*buf != NONCE_SERVER_HELLO)
            exit(4);
        
        buf += 3;
        memcpy(peer_nonce, buf, NONCE_SIZE);
        buf += NONCE_SIZE;

        if (*buf != CERTIFICATE)
            exit(4);

        buf += 3;
        if (*buf != PUBLIC_KEY)
            exit(4);
        buf += 1;
        uint16_t cert_pub_key_len = ntohs(*(uint16_t *)buf);
        buf += 2;
        uint8_t *cert_pub_key = buf;

        buf += cert_pub_key_len;
        if (*buf != SIGNATURE)
            exit(4);
        buf += 1;
        uint16_t sig_len = ntohs(*(uint16_t *)buf);
        buf += 2;
        uint8_t *signature = buf;

        if(verify(cert_pub_key, cert_pub_key_len, signature, sig_len, ec_ca_public_key) != 1)
            exit(1);
        
        load_peer_public_key(cert_pub_key, cert_pub_key_len);
        derive_secret();
        derive_keys();

        buf += sig_len;
        if (*buf != NONCE_SIGNATURE_SERVER_HELLO)
            exit(4);
        buf += 1;
        uint16_t nonce_sig_len = ntohs(*(uint16_t *)buf);
        buf += 2;
        uint8_t *nonce_signature = buf;

        print("About to verify");

        if(verify(nonce, NONCE_SIZE, nonce_signature, nonce_sig_len, ec_peer_public_key) != 1)
            exit(2);

        state_sec = CLIENT_KEY_EXCHANGE_REQUEST_SEND;
        break;
    }
    case SERVER_KEY_EXCHANGE_REQUEST_AWAIT: {
        if (*buf != KEY_EXCHANGE_REQUEST)
            exit(4);

        print("RECV KEY EXCHANGE REQUEST");
        print_tlv(buf, length);
        /* Insert Key Exchange Request receiving logic here */

        buf += 3;
        if (*buf != CERTIFICATE)
            exit(4);
        
        buf += 3;
        if (*buf != PUBLIC_KEY)
            exit(4);
        
        buf += 1;
        uint16_t cert_pub_key_len = ntohs(*(uint16_t *)buf);
        buf += 2;
        uint8_t *cert_pub_key = buf;
        load_peer_public_key(cert_pub_key, cert_pub_key_len);

        buf += cert_pub_key_len;
        if (*buf != SIGNATURE)
            exit(4);
        buf += 1;
        uint16_t cert_sig_len = ntohs(*(uint16_t *)buf);
        buf += 2;
        uint8_t *cert_sig = buf;

        if(verify(cert_pub_key, cert_pub_key_len, cert_sig, cert_sig_len, ec_peer_public_key) != 1)
            exit(1);
        
        buf += cert_sig_len;
        if (*buf != NONCE_SIGNATURE_KEY_EXCHANGE_REQUEST)
            exit(4);
        buf += 1;
        uint16_t nonce_sig_len = ntohs(*(uint16_t *)buf);
        buf += 2;
        uint8_t *nonce_sig = buf;


        if(verify(nonce, NONCE_SIZE, nonce_sig, nonce_sig_len, ec_peer_public_key) != 1)
            exit(2);


        state_sec = SERVER_FINISHED_SEND;
        derive_secret(); 
        derive_keys();
        break;
    }
    case CLIENT_FINISHED_AWAIT: {
        if (*buf != FINISHED)
            exit(4);

        print("RECV FINISHED");

        state_sec = DATA_STATE;
        break;
    }
    case DATA_STATE: {
        if (*buf != DATA)
            exit(4);

        /* Insert Data receiving logic here */

        // PT refers to the resulting plaintext size in bytes
        // CT refers to the received ciphertext size
        // fprintf(stderr, "RECV DATA PT %ld CT %hu\n", data_len, cip_len);

        buf += 6;
        uint8_t *IV = buf;
        buf += IV_SIZE;

        buf += 1;
        uint16_t ciphertext_len = ntohs(*(uint16_t *)buf);
        buf += 2;
        uint8_t *ciphertext = buf;
        buf += ciphertext_len;

        uint8_t *Recieved_IV_Cipher = malloc(IV_SIZE + ciphertext_len);
        memcpy(Recieved_IV_Cipher, IV, IV_SIZE);
        Recieved_IV_Cipher += IV_SIZE;
        memcpy(Recieved_IV_Cipher, ciphertext, ciphertext_len);
        Recieved_IV_Cipher -= IV_SIZE;

        uint8_t digest[MAC_SIZE];
        hmac(Recieved_IV_Cipher, IV_SIZE + ciphertext_len, digest);


        buf += 3;
        if(memcmp(digest, buf, MAC_SIZE) != 0)
            exit(3);
        
        uint8_t output_data[MAX_PAYLOAD];
        size_t output_size = decrypt_cipher(ciphertext, ciphertext_len, IV, output_data);
        output_io(output_data, output_size);


        break;
    }
    default:
        break;
    }
}
