#include <stdio.h>      // For printf
#include <stdlib.h>     // For exit
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>      // For getnameinfo
#include <ifaddrs.h>    // For getifaddrs, freeifaddrs
#include <string.h>     // For strcmp, strcpy
#include <signal.h>
#include <pcap.h>
#include "headers.h"

typedef struct packetlist{
    int packetcount;
    struct pcap_pkthdr pkthdr[MAX_PACKETS];
    unsigned char *packet[MAX_PACKETS];
}packetlist;

int filter=-1;

char* arpop_tostr(uint16_t op){
    if(op==ARPOP_REQUEST){
        return "Request";
    }else if(op==ARPOP_InREPLY){
        return "InARP Reply";
    }else if(op==ARPOP_REPLY){
        return "Reply";
    }else if(op==ARPOP_RREQUEST){
        return "RARP Request";
    }else if(op==ARPOP_RREPLY){
        return "RARP Request";
    }else if(op==ARPOP_InREQUEST){
        return "InARP Request";
    }else{
        return "Unknown";
    }
}

char* port_to_str(uint16_t prt){
    if(prt==80){
        return " (HTTP)";
    }else if(prt==443){
        return " (HTTPS)";
    }else if(prt==53){
        return " (DNS)";
    }else{
        return " (Unknown)";
    }
}

char* ipp_tostr(uint8_t ipp){
    if(ipp==6){
        return "TCP";
    }else if(ipp==17){
        return "UDP";
    }else{
        return "Unknown";
    }
}
//for storing the packets from previous sessions
packetlist *packets=NULL;

/* Global pcap handle pointer (non-NULL while a capture is active). */
volatile pcap_t *current_pcap_handle = NULL;

/* SIGINT (Ctrl-C) handler: set a flag and break pcap loop if active. */
volatile sig_atomic_t sigint_flag = 0;
void sigint_handler(int signo) {
    (void)signo;
    sigint_flag = 1;
    if (current_pcap_handle != NULL) {
        pcap_breakloop((pcap_t *)current_pcap_handle);
    }
    // Force stdin to be non-blocking temporarily to break out of fgets
    printf("\n[Ctrl+C pressed]");
    fflush(stdout);
}

/* Read an integer from stdin into out.
   Returns: 1 on success, 0 if interrupted by Ctrl-C (caller should re-list menu), and exits on EOF (Ctrl-D).
*/
int read_int_or_handle_sigint(int *out) {
    char buf[128];
    while (1) {
        if (sigint_flag) {
            sigint_flag = 0;
            printf("\n");
            return 0; // tell caller to re-list
        }
        
        fflush(stdout);
        
        if (fgets(buf, sizeof buf, stdin) == NULL) {
            if (feof(stdin)) {
                printf("\nEOF received. Exiting.\n");
                exit(EXIT_SUCCESS);
            }
            if (sigint_flag) {
                sigint_flag = 0;
                printf("\n");
                return 0;
            }
            clearerr(stdin);
            continue;
        }
        
        // Check again after fgets in case Ctrl+C was pressed during input
        if (sigint_flag) {
            sigint_flag = 0;
            printf("\n");
            return 0;
        }
        
        // Handle empty input (just Enter pressed)
        if (buf[0] == '\n') {
            printf("Please enter a number: ");
            continue;
        }
        
        char *endptr;
        long val = strtol(buf, &endptr, 10);
        if (endptr == buf || (*endptr != '\n' && *endptr != '\0')) {
            printf("Invalid input, try again: ");
            continue;
        }
        *out = (int)val;
        return 1;
    }
}

char* ether_typetostr(uint16_t ether_type){
    if(ether_type==ETHERTYPE_IP){
        return "IPv4";
    }else if(ether_type==ETHERTYPE_ARP){
        return "ARP";
    }else if(ether_type==ETHERTYPE_IPV6){
        return "IPv6";
    }else{
        return "Unknown";
    }
}

void packet_handler(unsigned char *user_data, const struct pcap_pkthdr *pkthdr, const unsigned char *packet) {
    // pkthdr contains packet metadata (e.g., length, timestamp)
    // packet contains the raw packet data
    packetlist *packets=(packetlist*)user_data;
    if(packets->packetcount>=MAX_PACKETS){
        printf("capacity for storing packets exceeded\n");
    }else{
    packets->pkthdr[packets->packetcount]=*pkthdr;
    packets->packet[packets->packetcount]=(unsigned char*)malloc(pkthdr->caplen);
    // packets->packet[packets->packetcount]=*packet;
    memcpy(packets->packet[packets->packetcount],packet,pkthdr->caplen);
    }

    // char *timestamp_str = ctime((const time_t *)&pkthdr->ts.tv_sec);
    printf("-----------------------------------------\n");
    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n",packets->packetcount+1,pkthdr->ts.tv_sec,pkthdr->ts.tv_usec,pkthdr->caplen);
    // print_payload(packet,pkthdr->len);

    //constructing ethernet header from the packet
    const struct ether_header *eth_header = (const struct ether_header *)packet;
    //printing payload
    // printf("packet payload ------------------\n");

    if(pkthdr->caplen < sizeof(struct ether_header)){
        printf("frame too small to be an ethernet frame\n");
        packets->packetcount++;
        return;
    }
    printf("L2 (Ethernet): Dst MAC: %02X:%02X:%02X:%02X:%02X:%02X | Src MAC: %02X:%02X:%02X:%02X:%02X:%02X |\nEtherType: ",
           eth_header->ether_dhost[0], eth_header->ether_dhost[1], eth_header->ether_dhost[2],
           eth_header->ether_dhost[3], eth_header->ether_dhost[4], eth_header->ether_dhost[5],
           eth_header->ether_shost[0], eth_header->ether_shost[1], eth_header->ether_shost[2],
           eth_header->ether_shost[3], eth_header->ether_shost[4], eth_header->ether_shost[5]);
    
    uint16_t ether_type = ntohs(eth_header->ether_type);

    


    // Check the EtherType to see what kind of packet is inside
    if (ether_type == ETHERTYPE_IP) { // ETHERTYPE_IP is a constant for 0x0800

        const struct ip *ip_hdr;

        //ip header starts just after ether header
        ip_hdr=(const struct ip*)(packet+sizeof(struct ether_header));

        printf("IPv4 (0x%04x)\n",ether_type);
        printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%d) |\n", 
               inet_ntoa(ip_hdr->ip_src), inet_ntoa(ip_hdr->ip_dst), 
               ipp_tostr(ip_hdr->ip_p), ip_hdr->ip_p);
        printf("TTL: %d\n", ip_hdr->ip_ttl);
        printf("ID: 0x%04X | Total Length: %d | Header Length: %d bytes", 
               ntohs(ip_hdr->ip_id), ntohs(ip_hdr->ip_len), ip_hdr->ip_hl * 4);
        
        // Decode flags properly
        uint16_t flags_and_frag = ntohs(ip_hdr->ip_off);
        int reserved = (flags_and_frag & IP_RF) ? 1 : 0;
        int dont_fragment = (flags_and_frag & IP_DF) ? 1 : 0;
        int more_fragments = (flags_and_frag & IP_MF) ? 1 : 0;
        uint16_t fragment_offset = (flags_and_frag & IP_OFFMASK) * 8;
        
        if (reserved || dont_fragment || more_fragments || fragment_offset > 0) {
            printf(" | Flags: [");
            if (reserved) printf("Reserved ");
            if (dont_fragment) printf("DF ");
            if (more_fragments) printf("MF");
            printf("]");
            if (fragment_offset > 0) printf(" | Fragment Offset: %d", fragment_offset);
        }
        printf("\n");

        //diving into   L4

        // for tcp 
        if(ip_hdr->ip_p == 6){
            printf("L4 (TCP): ");
            struct tcphdr* tcp = (struct tcphdr*)((unsigned char*)ip_hdr + ip_hdr->ip_hl*4);
            printf("L4 (TCP): Src Port: %u%s | Dst Port: %u%s | Seq: %u | Ack: %u | Flags: [",
                   ntohs(tcp->th_sport), port_to_str(ntohs(tcp->th_sport)),
                   ntohs(tcp->th_dport), port_to_str(ntohs(tcp->th_dport)),
                   ntohl(tcp->th_seq), ntohl(tcp->th_ack));
            
            if(tcp->th_flags & TH_SYN) printf("SYN ");
            if(tcp->th_flags & TH_FIN) printf("FIN ");
            if(tcp->th_flags & TH_RST) printf("RST ");
            if(tcp->th_flags & TH_ACK) printf("ACK ");
            if(tcp->th_flags & TH_PUSH) printf("PSH ");
            if(tcp->th_flags & TH_URG) printf("URG ");
            printf("]\n");

            printf("Window: %d | Checksum: 0x%04X | Header Length: %d bytes\n",
                   ntohs(tcp->th_win), ntohs(tcp->th_sum), tcp->th_off * 4);

            //L7 layer

            unsigned char* payload=(unsigned char*)tcp + tcp->th_off*4;
            int payload_len=ntohs(ip_hdr->ip_len) - ip_hdr->ip_hl*4 - tcp->th_off*4;
            
            uint16_t src_port = ntohs(tcp->th_sport);
            uint16_t dst_port = ntohs(tcp->th_dport);
            char* proto_name = "Unknown";
            
            if (src_port == 80 || dst_port == 80) proto_name = "HTTP";
            else if (src_port == 443 || dst_port == 443) proto_name = "HTTPS/TLS";
            else if (src_port == 53 || dst_port == 53) proto_name = "DNS";
            
            printf("L7 (Payload): Identified as %s on port %u - %d bytes\n", proto_name, dst_port, payload_len);

            int n=payload_len<64 ? payload_len : 64;
            if (n > 0) {
                printf("Data (first %d bytes):\n",n);
                for(int i=0;i<n;i+=16){
                    // Print hex values
                    for(int j=0; j<16 && (i+j)<n; j++){
                        printf("%02X ", payload[i+j]);
                    }
                    // Pad with spaces if line is short
                    for(int j=n-i; j<16; j++){
                        printf("   ");
                    }
                    printf(" ");
                    // Print ASCII values
                    for(int j=0; j<16 && (i+j)<n; j++){
                        char c = payload[i+j];
                        printf("%c", (c>=32 && c<=126) ? c : '.');
                    }
                    printf("\n");
                }
            }
        }

        // now working on udp

        else if(ip_hdr->ip_p == 17){
            printf("L4 (UDP): ");
            struct udphdr* udp = (struct udphdr*)((unsigned char*)ip_hdr + ip_hdr->ip_hl*4);
            printf("Src Port: %u%s | ",ntohs(udp->uh_sport),port_to_str(ntohs(udp->uh_sport)));
            printf("Dst Port: %u%s | ",ntohs(udp->uh_dport),port_to_str(ntohs(udp->uh_dport)));
            printf("Length: %u | ",ntohs(udp->uh_ulen));
            printf("Checksum: 0x%04x\n",ntohs(udp->uh_sum));

            //L7 layer

            unsigned char* payload = (unsigned char*)udp + sizeof(struct udphdr);
            int payload_len = ntohs(udp->uh_ulen) - sizeof(struct udphdr);
            
            uint16_t src_port = ntohs(udp->uh_sport);
            uint16_t dst_port = ntohs(udp->uh_dport);
            char* proto_name = "Unknown";
            
            if (src_port == 80 || dst_port == 80) proto_name = "HTTP";
            else if (src_port == 443 || dst_port == 443) proto_name = "HTTPS/TLS";
            else if (src_port == 53 || dst_port == 53) proto_name = "DNS";
            
            printf("L7 (Payload): Identified as %s on port %u - %d bytes\n", proto_name, dst_port, payload_len);

            int n=payload_len<64 ? payload_len : 64;
            if (n > 0) {
                printf("Data (first %d bytes):\n",n);
                for(int i=0;i<n;i+=16){
                    // Print hex values
                    for(int j=0; j<16 && (i+j)<n; j++){
                        printf("%02X ", payload[i+j]);
                    }
                    // Pad with spaces if line is short
                    for(int j=n-i; j<16; j++){
                        printf("   ");
                    }
                    printf(" ");
                    // Print ASCII values
                    for(int j=0; j<16 && (i+j)<n; j++){
                        char c = payload[i+j];
                        printf("%c", (c>=32 && c<=126) ? c : '.');
                    }
                    printf("\n");
                }
            }
        }
    } else if (ether_type == ETHERTYPE_ARP) { // 0x0806
        printf("ARP (0x%04x)\n",ether_type);

        //llm code starts//
        struct arphdr *arp = (struct arphdr *)(packet + sizeof(struct ether_header));
uint16_t op = ntohs(arp->ar_op);

    // Pointer to variable-length addresses
    unsigned char *ptr = (unsigned char *)(arp + 1);

    unsigned char *sha = ptr;                         // sender MAC
    unsigned char *spa = ptr + arp->ar_hln;          // sender IP
    unsigned char *tha = ptr + arp->ar_hln + arp->ar_pln; // target MAC
    unsigned char *tpa = ptr + 2*arp->ar_hln + arp->ar_pln; // target IP

    char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, spa, sender_ip, sizeof(sender_ip));
    inet_ntop(AF_INET, tpa, target_ip, sizeof(target_ip));

    printf("L3 (ARP): Operation: %s (%u) | ", arpop_tostr(op), op);
    printf("Sender IP: %s | Target IP: %s | ", sender_ip, target_ip);

    printf("Sender MAC: %02X:%02X:%02X:%02X:%02X:%02X | ",
           sha[0], sha[1], sha[2], sha[3], sha[4], sha[5]);

    printf("Target MAC: %02X:%02X:%02X:%02X:%02X:%02X\n",
           tha[0], tha[1], tha[2], tha[3], tha[4], tha[5]);

    printf("HW Type: %u | Proto Type: 0x%04x | HW Len: %u | Proto Len: %u\n",
           ntohs(arp->ar_hrd), ntohs(arp->ar_pro), arp->ar_hln, arp->ar_pln);

        //llm code ends// (8-10 & 13-14)
    } else if (ether_type == ETHERTYPE_IPV6) { // 0x86DD
        printf("IPv6 (0x%04x)\n",ether_type);

        const struct ip6_hdr *ip_hdr;

        ip_hdr=(const struct ip6_hdr*)(packet+sizeof(struct ether_header));

        printf("IPv6 (0x%04x)\n",ether_type);
        printf("L3 (IPv6): ");

        // llm code starts//
        char src[INET6_ADDRSTRLEN];
        char dst[INET6_ADDRSTRLEN];

    // Convert binary to human-readable
        inet_ntop(AF_INET6, &ip_hdr->ip6_src, src, sizeof(src));
        inet_ntop(AF_INET6, &ip_hdr->ip6_dst, dst, sizeof(dst));


        printf("Src IP: %s | ",src);
        printf("Dst IP: %s | ",dst);
        // printf("Next Header: %d | ",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_nxt);
        //llm code ends// (11-12)

        int nxt_hdr=ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_nxt;
        if(nxt_hdr==6){
            printf("Next header: TCP (%d) | ",nxt_hdr);
        }else if(nxt_hdr==17){
            printf("Next header: UDP (%d) | ",nxt_hdr);
        }else{
            printf("Next header (other) (%d) | ",nxt_hdr);
        }
        printf("Hop Limit: %d | ",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_hlim);
        printf("Traffic class: %d | ",ip_hdr->ip6_ctlun.ip6_un2_vfc);
        printf("Flow label: %d | ",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_flow);
        printf("Payload Length: %d\n",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_plen);


        // diving into L4

        if(nxt_hdr == 6){
            printf("L4 (TCP): ");
            struct tcphdr* tcp = (struct tcphdr*)((unsigned char*)ip_hdr + sizeof(struct ip6_hdr));
            printf("Source port: %u%s | ",ntohs(tcp->th_sport),port_to_str(ntohs(tcp->th_sport)));
            printf("Dst Port: %u%s | ",ntohs(tcp->th_dport),port_to_str(ntohs(tcp->th_dport)));
            printf("Seq: %u | ",ntohl(tcp->th_seq));
            printf("Ack: %u | ",ntohl(tcp->th_ack));
            printf("Flags: ");
            if(tcp->syn) printf("[SYN] ");
            if(tcp->fin) printf("[FIN] ");
            if(tcp->rst) printf("[RST] ");
            if(tcp->ack) printf("[ACK] ");
            if(tcp->psh) printf("[PUSH] ");
            if(tcp->urg) printf("[URG] ");
            printf("\n");

            printf("Window: %d | ",ntohs(tcp->th_win));
            printf("Checksum: 0x%04x | ",ntohs(tcp->th_sum));
            printf("Header Length: %d bytes\n",ntohs(tcp->th_off*4));

            unsigned char* payload = (unsigned char*)tcp + (tcp->th_off*4);
            int payload_len = ntohs(ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_plen) - tcp->th_off*4;

            printf("L7 (Payload): Identified as %s on port %u - %d bytes\n",port_to_str(ntohs(tcp->th_dport)),ntohs(tcp->th_dport),payload_len);

            int n=payload_len<64 ? payload_len : 64;
            printf("Data (first %d bytes):\n",n);
            printf("Hex Format -----------------\n");
            for(int i=0;i<n;i++){
                printf("%02x ",payload[i]);
                if((i+1)%16 == 0){
                    printf("\n");
                }
            }
            printf("\n");
            printf("ASCII Format --------------\n");
            for(int i=0;i<n;i++){
                if(payload[i]>=32 && payload[i]<=126){
                    printf("%c",payload[i]);
                }else{
                    printf(".");
                }
                // printf("%c",payload[i]);

                if((i+1)%16 == 0){
                    printf("\n");
                }
            }
            printf("\n");
        }

        // now working on udp

        else if(nxt_hdr == 17){
            printf("L4 (UDP): ");
            struct udphdr* udp = (struct udphdr*)((unsigned char*)ip_hdr + sizeof(struct ip6_hdr));
            printf("Src Port: %u%s | ",ntohs(udp->uh_sport),port_to_str(ntohs(udp->uh_sport)));
            printf("Dst Port: %u%s | ",ntohs(udp->uh_dport),port_to_str(udp->uh_dport));
            printf("Length: %u | ",ntohs(udp->uh_ulen));
            printf("Checksum: 0x%04x\n",udp->uh_sum);

            unsigned char* payload = (unsigned char*)udp + sizeof(struct udphdr);
            int payload_len = ntohs(udp->uh_ulen) - sizeof(struct udphdr);
            printf("L7 (Payload): Identified as %s on port %u - %d bytes\n",port_to_str(ntohs(udp->uh_dport)),ntohs(udp->uh_dport),payload_len);

            int n=payload_len<64 ? payload_len : 64;
            printf("Data (first %d bytes):\n",n);

            printf("Hex format--------------\n");
            for(int i=0;i<n;i++){
                printf("%02x ",payload[i]);

                if((i+1)%16 == 0){
                    printf("\n");
                }
            }
            printf("\n");
            printf("ASCII Format ----------------\n");
            for(int i=0;i<n;i++){
                if(payload[i]>=32 && payload[i]<=126){
                    printf("%c",payload[i]);
                }
                else{
                    printf(".");
                }
                // printf("%c",payload[i]);
                if((i+1)%16 == 0){
                    printf("\n");
                }
            }
            printf("\n");
        }
    } else {
        printf("Unknown (0x%04X)\n", ether_type);
    }
    // printf("(0x%04x)\n",ether_type);

    
    if(packets->packetcount<MAX_PACKETS){
    packets->packetcount++;
    }
}


void print_data(const unsigned char *data, int len, const char* title) {
    if (len <= 0) {
        return;
    }

    printf("\n  %s (%d bytes)\n", title, len);
    printf("  ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\n");

    const int line_width = 16;
    for (int i = 0; i < len; i++) {
        // Print hex value
        if (i % line_width == 0) {
            printf("    %04x: ", i);
        }
        printf("%02x ", data[i]);

        // Print ASCII value at the end of the line
        if ((i + 1) % line_width == 0 || i == len - 1) {
            // Fill remaining hex space if line is short
            if (i == len - 1) {
                for (int j = 0; j < line_width - 1 - (i % line_width); j++) {
                    printf("   ");
                }
            }
            printf(" |");
            for (int j = i - (i % line_width); j <= i; j++) {
                printf("%c", isprint(data[j]) ? data[j] : '.');
            }
            printf("|\n");
        }
    }
}



void finalphase(int i,unsigned char *packet,struct pcap_pkthdr pkthdr){
    printf("~~~~~~~~~~~~~~~~~~~~~~~~~~~\n");
    printf("|detailed packet analysis|\n");
    printf("~~~~~~~~~~~~~~~~~~~~~~~~~~~\n");
    printf("\n\n PACKET SUMMARY\n");
    printf("^^^^^^^^^^^^^^^^^^^^^^^^^^\n");

    printf("Packet ID:\t\t#%d\n",i);
    printf("Timestamp:\t\t%ld.%06ld\n",pkthdr.ts.tv_sec,pkthdr.ts.tv_usec);
    printf("Frame Length:\t\t%d bytes\n",pkthdr.len);
    printf("Captured:\t\t%d bytes\n",pkthdr.caplen);

    printf("\n\nLayer by Layer Analysis\n");
    printf("--------------------------\n");

    printf("Layer 2 analysis\n");
    printf("~~~~~~~~~~~~~~~~~~~~\n");

    const struct ether_header *eth_header = (const struct ether_header *)packet;
    printf("Dst MAC:\t\t%02x:%02x:%02x:%02x:%02x:%02x\n",
           eth_header->ether_dhost[0], eth_header->ether_dhost[1], eth_header->ether_dhost[2],
           eth_header->ether_dhost[3], eth_header->ether_dhost[4], eth_header->ether_dhost[5]);
           printf("\tHex: %02x %02x %02x %02x %02x %02x\n",eth_header->ether_dhost[0], eth_header->ether_dhost[1], eth_header->ether_dhost[2],
           eth_header->ether_dhost[3], eth_header->ether_dhost[4], eth_header->ether_dhost[5]);

    printf("Src MAC:\t\t%02x:%02x:%02x:%02x:%02x:%02x\n",
           eth_header->ether_shost[0], eth_header->ether_shost[1], eth_header->ether_shost[2],
           eth_header->ether_shost[3], eth_header->ether_shost[4], eth_header->ether_shost[5]);
           printf("\tHex: %02x %02x %02x %02x %02x %02x\n",eth_header->ether_shost[0], eth_header->ether_shost[1], eth_header->ether_shost[2],
           eth_header->ether_shost[3], eth_header->ether_shost[4], eth_header->ether_shost[5]);
    
           uint16_t ether_type = ntohs(eth_header->ether_type);
           printf("EtherType:\t\t0x%04x (%s) (Bytes 12-13)\n",ntohs(ether_type),ether_typetostr(ntohs(ether_type)));
           printf("\tHex: %02x %02x",ether_type&0xFF,(ether_type>>8)&0xFF);
    
           const unsigned char *l3_packet = packet+sizeof(struct ether_header);
           const unsigned char *l4_packet = NULL;
            const unsigned char *payload = NULL;
            int payload_len=0;
    if(ntohs(ether_type)==ETHERTYPE_IP){
        printf("IPv4 header (Layer 3)\n");
        printf("~~~~~~~~~~~~~~~~~~~~~\n");

        const struct ip* ip_hdr;
        ip_hdr=(const struct ip*)(packet+sizeof(struct ether_header));
        printf("Version: %u\n",ip_hdr->ip_v);
        printf("\tHex: %02x",ip_hdr->ip_v);
        printf("Header Length:\t%u bytes\n",ntohs(ip_hdr->ip_hl*4));
        printf("\tHex: %02x",ntohs(ip_hdr->ip_hl*4));
        printf("Type of Service: 0x%02x (%u)",ip_hdr->ip_tos,ip_hdr->ip_tos);
        printf("|_ ");
        uint8_t tos=ip_hdr->ip_tos;
        uint8_t dscp = tos>>2;  //separating first 6 bits
        uint8_t ecn=tos & 0x03; //separating last 2 bits

        printf("DSCP: %u, ECN: %u\n",dscp,ecn);
        printf("Total Length:\t%u bytes\n",ip_hdr->ip_len);
        int total_length=ip_hdr->ip_len;
        printf("\tHex: %02x %02x\n",total_length&0xFF,(total_length>>8)&0xFF);

        printf("Identification: 0x%x (%u)\n",ntohs(ip_hdr->ip_id),ntohs(ip_hdr->ip_id));
        __u_short ipid=ntohs(ip_hdr->ip_id);
        printf("\tHex: %02x %02x",ipid&0xFF,(ipid>>8)&0xFF);
        printf("Flags:\t\t\t0x%04x\n",ntohs(ip_hdr->ip_off));
        uint16_t temp=ntohs(ip_hdr->ip_off);
        int reserved_bit = (temp & IP_RF) ? 1:0;
        int dont_fragment_bit = (temp & IP_DF) ?  1:0;
        int more_fragments_bit = (temp & IP_MF) ? 1:0;

        printf("|--- Reserved: %d, Dont Fragment: %d, More fragments: %d\n",reserved_bit,dont_fragment_bit,more_fragments_bit);
        printf("|----Fragment Offset: %u bytes\n",(ipid & IP_OFFMASK)*8);

        printf("Time to Live:\t%u\n",ip_hdr->ip_ttl);
        printf("Protocol\t%u (%s)\n",ip_hdr->ip_p,ipp_tostr(ip_hdr->ip_p));
        printf("Header Checksum: 0x%4x",ip_hdr->ip_sum);
        __u_short ipsum = ip_hdr->ip_sum;
        printf("|-----Hex: %02x %02x\n",ipsum&0xFF,(ipsum>>8)&0xFF);
        printf("Src IP:\t%s\n",inet_ntoa(ip_hdr->ip_src));
        printf("|-----Hex: %08x\n",ntohl(ip_hdr->ip_src.s_addr));
        printf("Dst IP:\t%s\n",inet_ntoa(ip_hdr->ip_dst));
        printf("|-----Hex: %08x\n",ntohl(ip_hdr->ip_dst.s_addr));

        l4_packet=l3_packet + ip_hdr->ip_hl*4;

        //llm code starts//
        if (ip_hdr->ip_p == IPPROTO_TCP) {
            printf("\n  L4 TCP Header\n");
            printf("  ~~~~~~~~~~~~~~~~~\n");
            const struct tcphdr *tcp_hdr = (const struct tcphdr *)l4_packet;
            uint tcp_header_len = tcp_hdr->th_off * 4;
            printf("  Source Port:\t\t%u\n", ntohs(tcp_hdr->th_sport));
            printf("  Destination Port:\t%u\n", ntohs(tcp_hdr->th_dport));
            printf("  Sequence Number:\t%u\n", ntohl(tcp_hdr->th_seq));
            printf("  Ack Number:\t\t%u\n", ntohl(tcp_hdr->th_ack));
            printf("  Header Length:\t%u bytes\n", tcp_header_len);
            printf("  Flags:\t\t");
            if(tcp_hdr->th_flags & TH_FIN) printf("[FIN] ");
            if(tcp_hdr->th_flags & TH_SYN) printf("[SYN] ");
            if(tcp_hdr->th_flags & TH_RST) printf("[RST] ");
            if(tcp_hdr->th_flags & TH_PUSH) printf("[PSH] ");
            if(tcp_hdr->th_flags & TH_ACK) printf("[ACK] ");
            if(tcp_hdr->th_flags & TH_URG) printf("[URG] ");
            printf("\n");
            printf("  Window Size:\t\t%u\n", ntohs(tcp_hdr->th_win));
            printf("  Checksum:\t\t0x%04x\n", ntohs(tcp_hdr->th_sum));
            printf("  Urgent Pointer:\t%u\n", ntohs(tcp_hdr->th_urp));

            payload = l4_packet + tcp_header_len;
            payload_len = ntohs(ip_hdr->ip_len) - ip_hdr->ip_hl*4 - tcp_header_len;
        } else if (ip_hdr->ip_p == IPPROTO_UDP) {
            printf("\n  L4 UDP Header\n");
            printf("  ~~~~~~~~~~~~~~~~~\n");
            const struct udphdr *udp_hdr = (const struct udphdr *)l4_packet;
            printf("  Source Port:\t\t%u\n", ntohs(udp_hdr->uh_sport));
            printf("  Destination Port:\t%u\n", ntohs(udp_hdr->uh_dport));
            printf("  Length:\t\t%u\n", ntohs(udp_hdr->uh_ulen));
            printf("  Checksum:\t\t0x%04x\n", ntohs(udp_hdr->uh_sum));

            payload = l4_packet + sizeof(struct udphdr);
            payload_len = ntohs(udp_hdr->uh_ulen) - sizeof(struct udphdr);
        }

        //llm code ends//
    }
     else if (ether_type == ETHERTYPE_IPV6) { // 0x86DD
        printf("IPv6 Header (Layer 3)\n");
        printf("---------------\n");
        const struct ip6_hdr *ip_hdr;

        ip_hdr=(const struct ip6_hdr*)(packet+sizeof(struct ether_header));

        uint32_t flow_val=ntohl(ip_hdr->ip6_flow);

        //version is first 4 bytes
        uint8_t version = (ntohl(ip_hdr->ip6_flow) >> 28) & 0x0F;
        printf("Version:\t%u\n",version);

        //next 8 bytes denote traffic class
        uint8_t traffic_class=(flow_val >> 20) & 0xFF;
        printf("Traffic Class:\t0x%02x\n",traffic_class);

        printf("Flow Label:\t0x%05x\n",flow_val & 0xFFFFF);
        printf("Payload Length:\t%u\n",ntohs(ip_hdr->ip6_plen));
        printf("Next Header:\t%u (%s)\n",ip_hdr->ip6_nxt,ipp_tostr(ip_hdr->ip6_nxt));
        printf("Hop limit:\t%u\n",ip_hdr->ip6_hlim);

        // llm code starts//
        char src[INET6_ADDRSTRLEN];
        char dst[INET6_ADDRSTRLEN];

    // Convert binary to human-readable
        inet_ntop(AF_INET6, &ip_hdr->ip6_src, src, sizeof(src));
        inet_ntop(AF_INET6, &ip_hdr->ip6_dst, dst, sizeof(dst));


        printf("Src IP: %s | ",src);
        printf("Dst IP: %s | ",dst);
        // printf("Next Header: %d | ",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_nxt);
        //llm code ends// (11-12)

        int nxt_hdr=ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_nxt;
        // if(nxt_hdr==6){
        //     printf("TCP header (Layer 4)\n");
        //     printf("======================\n\n");

        // }else if(nxt_hdr==17){
        //     printf("Next header: UDP (%d) | ",nxt_hdr);
        // }else{
        //     printf("Next header (other) (%d) | ",nxt_hdr);
        // }
        // printf("Hop Limit: %d | ",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_hlim);
        // printf("Traffic class: %d | ",ip_hdr->ip6_ctlun.ip6_un2_vfc);
        // printf("Flow label: %d | ",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_flow);
        // printf("Payload Length: %d\n",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_plen);


        // diving into L4

        if(nxt_hdr == 6){
            printf("TCP header (Layer 4)\n");
            printf("===================\n\n");
            struct tcphdr* tcp = (struct tcphdr*)((unsigned char*)ip_hdr + sizeof(struct ip6_hdr));
            printf("Source port:\t%u%s\n",ntohs(tcp->th_sport),port_to_str(ntohs(tcp->th_sport)));
            printf("Dst Port:\t%u%s\n",ntohs(tcp->th_dport),port_to_str(ntohs(tcp->th_dport)));
            printf("Seq:\t%u\n",ntohl(tcp->th_seq));
            printf("Ack:\t%u\n",ntohl(tcp->th_ack));
            printf("Flags:\t");
            if(tcp->syn) printf("[SYN] ");
            if(tcp->fin) printf("[FIN] ");
            if(tcp->rst) printf("[RST] ");
            if(tcp->ack) printf("[ACK] ");
            if(tcp->psh) printf("[PUSH] ");
            if(tcp->urg) printf("[URG] ");
            printf("\n");

            printf("Window:\t%d\n",ntohs(tcp->th_win));
            printf("Checksum:\t0x%04x\n",ntohs(tcp->th_sum));
            printf("Header Length:\t%d bytes\n",ntohs(tcp->th_off*4));

            // unsigned char* payload = (unsigned char*)tcp + (tcp->th_off*4);
            // int payload_len = ntohs(ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_plen) - tcp->th_off*4;

            payload = l4_packet + tcp->th_off*4;
            payload_len = ntohs(ip_hdr->ip6_plen) - tcp->th_off*4;
        }

        // now working on udp

        else if(nxt_hdr == 17){
            printf("UDP Header layer (Layer 4)\n");
            printf("===========================\n\n");
            struct udphdr* udp = (struct udphdr*)((unsigned char*)ip_hdr + sizeof(struct ip6_hdr));
            printf("Src Port:\t%u%s\n",ntohs(udp->uh_sport),port_to_str(ntohs(udp->uh_sport)));
            printf("Dst Port:\t%u%s\n",ntohs(udp->uh_dport),port_to_str(udp->uh_dport));
            printf("Length:\t%u\n",ntohs(udp->uh_ulen));
            printf("Checksum:\t0x%04x\n",udp->uh_sum);

            payload = l4_packet + sizeof(struct udphdr);
            payload_len = ntohs(udp->uh_ulen) - sizeof(struct udphdr);
        }
    }else if(ether_type==ETHERTYPE_ARP){
                printf("ARP Header (Layer 3)\n");
                printf("~~~~~~~~~~~~~~~~~~~~~~~\n\n");

        //llm code starts//
        struct arphdr *arp = (struct arphdr *)(packet + sizeof(struct ether_header));
uint16_t op = ntohs(arp->ar_op);

    // Pointer to variable-length addresses
    unsigned char *ptr = (unsigned char *)(arp + 1);

    unsigned char *sha = ptr;                         // sender MAC
    unsigned char *spa = ptr + arp->ar_hln;          // sender IP
    unsigned char *tha = ptr + arp->ar_hln + arp->ar_pln; // target MAC
    unsigned char *tpa = ptr + 2*arp->ar_hln + arp->ar_pln; // target IP

    char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, spa, sender_ip, sizeof(sender_ip));
    inet_ntop(AF_INET, tpa, target_ip, sizeof(target_ip));

    printf("Operation:\t%s (%u)\n", arpop_tostr(op), op);
    printf("Sender IP:\t%s\nTarget IP:\t%s\n", sender_ip, target_ip);

    printf("Sender MAC:\t%02X:%02X:%02X:%02X:%02X:%02X\n",
           sha[0], sha[1], sha[2], sha[3], sha[4], sha[5]);

    printf("Target MAC:\t%02X:%02X:%02X:%02X:%02X:%02X\n",
           tha[0], tha[1], tha[2], tha[3], tha[4], tha[5]);

    printf("HW Type:\t%u\nProto Type:\t0x%04x\nHW Len:\t%u\nProto Len:\t%u\n",
           ntohs(arp->ar_hrd), ntohs(arp->ar_pro), arp->ar_hln, arp->ar_pln);

    }
    
    print_data(payload,payload_len,"L7 Payload");
    print_data(packet,pkthdr.caplen,"Full Pacekt Hex Dump");

    printf("\n\n~~~~~~~~~~END OF PACKET ANALYSIS YAY!!!~~~~~~~~~~~~~~~~~~~\n\n");
}
void sniff(pcap_if_t *list[MAX_INTERFACE], int type, int devindex){
    printf("\n[C-Shark] Starting capture on interface: %s\n", list[devindex]->name);

    if(type==3){
        if(packets==NULL){
            printf("[C-Shark] No previous session exists. Start sniffing first!\n");
            return;
        }
        printf("\n=== LAST SESSION SUMMARY ===\n");
        printf("Captured %d packets:\n\n", packets->packetcount);
        for(int i=0;i<packets->packetcount;i++){
    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n",i+1,packets->pkthdr[i].ts.tv_sec,packets->pkthdr[i].ts.tv_usec,packets->pkthdr[i].caplen);
    const struct ether_header *eth_header = (const struct ether_header *)packets->packet[i];
            if(packets->pkthdr[i].caplen < sizeof(struct ether_header)){
        printf("frame too small to be an ethernet frame\n");
        packets->packetcount++;
        printf("--------------------------\n");
        continue;
        }  
           uint16_t ether_type = ntohs(eth_header->ether_type);
           printf("EtherType: ");
        if(ether_type==ETHERTYPE_IP){
            const struct ip *ip_hdr;

        //ip header starts just after ether header
        ip_hdr=(const struct ip*)(packets->packet[i]+sizeof(struct ether_header));

        printf("IPv4 (0x%04x)\n",ether_type);
        printf("L3 (IPv4): ");
        printf("Src IP: %s | ",inet_ntoa(ip_hdr->ip_src));
        printf("Dest IP: %s | ",inet_ntoa(ip_hdr->ip_dst));
        // printf("Protocol: %d | ",ip_hdr->ip_p);
        printf("Protocol: ");
        if(ip_hdr->ip_p == 6){
            printf("L4: TCP (6)\n");
        }else if(ip_hdr->ip_p == 17){
            printf("L4: UDP (17)\n");
        }
        }else if(ether_type==ETHERTYPE_ARP){
        printf("ARP (0x%04x)\n",ether_type);
            struct arphdr *arp = (struct arphdr *)(packets->packet[i] + sizeof(struct ether_header));
uint16_t op = ntohs(arp->ar_op);
            unsigned char *ptr = (unsigned char *)(arp + 1);

    // unsigned char *sha = ptr;                         // sender MAC
    unsigned char *spa = ptr + arp->ar_hln;          // sender IP
    // unsigned char *tha = ptr + arp->ar_hln + arp->ar_pln; // target MAC
    unsigned char *tpa = ptr + 2*arp->ar_hln + arp->ar_pln; // target IP

    char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, spa, sender_ip, sizeof(sender_ip));
    inet_ntop(AF_INET, tpa, target_ip, sizeof(target_ip));

    printf("L3 (ARP): Operation: %s (%u)\n", arpop_tostr(op), op);
    // printf("Sender IP: %s | Target IP: %s | ", sender_ip, target_ip);
        }
        else if(ether_type==ETHERTYPE_IPV6){
                    printf("IPv6 (0x%04x)\n",ether_type);

        const struct ip6_hdr *ip_hdr;

        ip_hdr=(const struct ip6_hdr*)(packets->packet[i]+sizeof(struct ether_header));

        printf("IPv6 (0x%04x)\n",ether_type);
        printf("L3 (IPv6): ");

        // llm code starts//
        char src[INET6_ADDRSTRLEN];
        char dst[INET6_ADDRSTRLEN];

    // Convert binary to human-readable
        inet_ntop(AF_INET6, &ip_hdr->ip6_src, src, sizeof(src));
        inet_ntop(AF_INET6, &ip_hdr->ip6_dst, dst, sizeof(dst));


        printf("Src IP: %s | ",src);
        printf("Dst IP: %s | ",dst);
        // printf("Next Header: %d | ",ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_nxt);
        //llm code ends// (11-12)

        int nxt_hdr=ip_hdr->ip6_ctlun.ip6_un1.ip6_un1_nxt;
        if(nxt_hdr==6){
            printf("L4: TCP (%d)\n",nxt_hdr);
        }else if(nxt_hdr==17){
            printf("L4: UDP (%d)\n",nxt_hdr);
        }else{
            printf("L4: (other) (%d)\n",nxt_hdr);
        }
        }
        printf("--------------------\n");
        }

        printf("\nEnter packet ID to inspect (1-%d) or 0 to return: ", packets->packetcount);
        int pkt_id;
        if (!read_int_or_handle_sigint(&pkt_id)) {
            return;
        }
        if(pkt_id==0){
            return;
        }
        if(pkt_id < 1 || pkt_id > packets->packetcount){
            printf("Invalid packet ID. Must be between 1 and %d.\n", packets->packetcount);
            return;
        }
        finalphase(pkt_id, packets->packet[pkt_id-1], packets->pkthdr[pkt_id-1]);
        return;
    }

    // packetlist packets;
    if(packets != NULL) {
        // Free previous session packets
        for(int i = 0; i < packets->packetcount; i++) {
            free(packets->packet[i]);
        }
        free(packets);
    }
    packets=(packetlist*)malloc(sizeof(packetlist));
    packets->packetcount=0;
    
    if(type==2){
        printf("\n=== FILTER SELECTION ===\n");
        printf("1. HTTP (Port 80)\n");
        printf("2. HTTPS (Port 443)\n");
        printf("3. DNS (Port 53)\n");
        printf("4. ARP\n");
        printf("5. TCP\n");
        printf("6. UDP\n");
        printf("Choose filter (1-6): ");
        if (!read_int_or_handle_sigint(&filter)) {
            return;
        }
    }

    //type 1 by default
        char errbuf[PCAP_ERRBUF_SIZE];
        pcap_t *handle;

//llm code starts//
        // Open the device for sniffing
    // pcap_open_live(device, snapshot_length, promiscuous_mode, timeout_ms, errbuf)
        handle = pcap_open_live(list[devindex]->name,BUFSIZ,1,1000,errbuf);

        if(handle==NULL){
            fprintf(stderr,"could not open device %s for sniffing: %s\n", list[devindex]->name, errbuf);
            return ;
        }

        // Make the handle visible to the SIGINT handler
        current_pcap_handle = handle;

        printf("\n[C-Shark] Capture started! Press Ctrl+C to stop and return to menu.\n");
        printf("=======================================================\n");

        if(filter!=-1){
            //llm code starts//
        struct bpf_program fp;
        char fltr_str[200];
        bpf_u_int32 net=0;


        if(filter==1){
            strcpy(fltr_str,"port 80");
        }else if(filter==2){
            strcpy(fltr_str,"port 443");
        }else if(filter==3){
            strcpy(fltr_str,"port 53");
        }else if(filter==4){
            strcpy(fltr_str,"arp");
        }else if(filter==5){
            strcpy(fltr_str,"tcp");
        }else if(filter==6){
            strcpy(fltr_str,"udp");
        }

        if(pcap_compile(handle,&fp,fltr_str,0,net)==-1){
            fprintf(stderr,"couldnt parse the filter: %s\n",pcap_geterr(handle));
            return;
        }

        if(pcap_setfilter(handle,&fp)==-1){
            fprintf(stderr,"couldnt install filter: %s\n",pcap_geterr(handle));
            return;
        }
        //llm code ends//(images15-16)
    }
        // Start the capture loop. It will call packet_handler for each packet.
    // pcap_loop(handle, num_packets_to_capture, callback_function, user_data)
    // A value of -1 for num_packets means it will loop forever.
        pcap_loop(handle,-1,packet_handler,(unsigned char*)(packets));

        // Reset the handle and announce capture end
        current_pcap_handle = NULL;
        sigint_flag = 0; // Reset the flag
        printf("\n=======================================================\n");
        printf("[C-Shark] Capture stopped. Captured %d packets.\n", packets->packetcount);
        printf("[C-Shark] Returning to main menu...\n");

        pcap_close(handle);
//llm code ends//(img 4-7)
}
int main() {
    /* Register SIGINT handler so Ctrl-C can interrupt captures and return to the menu */
    signal(SIGINT, sigint_handler);
    
    printf("[C-Shark] The Command-Line Packet Predator\n");
    printf("==============================================\n");
    
    // Get interfaces once at startup
    pcap_if_t *alldevs = NULL;
    pcap_if_t *d;
    char errbuf[PCAP_ERRBUF_SIZE];
    int selected_interface = -1;
    pcap_if_t *list[MAX_INTERFACE] = {0};
    int seen_intrf = 0;

    printf("[C-Shark] Searching for available interfaces... ");
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "pcap_findalldevs failed: %s\n", errbuf);
        return 1;
    }
    printf("Found!\n\n");
    
    for (d = alldevs; d != NULL && seen_intrf < MAX_INTERFACE; d = d->next) {
        printf("%d. %s", seen_intrf + 1, d->name);
        if (d->description) printf(" (%s)", d->description);
        printf("\n");
        list[seen_intrf] = d;
        seen_intrf++;
    }

    printf("\nSelect an interface to sniff (1-%d): ", seen_intrf);
    int intrf_selection;
    if (!read_int_or_handle_sigint(&intrf_selection)) {
        pcap_freealldevs(alldevs);
        return 0;
    }
    if (intrf_selection < 1 || intrf_selection > seen_intrf) {
        printf("Invalid selection.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }
    selected_interface = intrf_selection - 1;
    printf("\n[C-Shark] Interface '%s' selected.\n", list[selected_interface]->name);
    
    // Main menu loop
    while (1) {
        printf("\n[C-Shark] What's next?\n\n");
        printf("1. Start Sniffing (All Packets)\n");
        printf("2. Start Sniffing (With Filters)\n");
        printf("3. Inspect Last Session\n");
        printf("4. Exit C-Shark\n\n");
        printf("Choose an option: ");

        int typeofsniff;
        if (!read_int_or_handle_sigint(&typeofsniff)) {
            continue; // Ctrl+C pressed, just re-show menu
        }
        
        if(typeofsniff==4){
            printf("\n[C-Shark] Goodbye! Happy hunting!\n");
            pcap_freealldevs(alldevs);
            return 0;
        }
        
        if(typeofsniff < 1 || typeofsniff > 4) {
            printf("Invalid option. Please choose 1-4.\n");
            continue;
        }
        
        sniff(list, typeofsniff, selected_interface);
        filter = -1; // Reset filter after each sniffing session
    }
    
    pcap_freealldevs(alldevs);
    return 0;
    return 0;
}