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
    u_char *packet[MAX_PACKETS];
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
}

/* Read an integer from stdin into out.
   Returns: 1 on success, 0 if interrupted by Ctrl-C (caller should re-list menu), and exits on EOF (Ctrl-D).
*/
int read_int_or_handle_sigint(int *out) {
    char buf[128];
    while (1) {
        if (sigint_flag) {
            sigint_flag = 0;
            return 0; // tell caller to re-list
        }
        if (fgets(buf, sizeof buf, stdin) == NULL) {
            if (feof(stdin)) {
                printf("\nEOF received. Exiting.\n");
                exit(EXIT_SUCCESS);
            }
            clearerr(stdin);
            continue;
        }
        char *endptr;
        long val = strtol(buf, &endptr, 10);
        if (endptr == buf) {
            printf("Invalid input, try again: ");
            continue;
        }
        *out = (int)val;
        return 1;
    }
}

void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    // pkthdr contains packet metadata (e.g., length, timestamp)
    // packet contains the raw packet data
    packetlist *packets=(packetlist*)user_data;
    if(packets->packetcount>=MAX_PACKETS){
        printf("capacity for storing packets exceeded\n");
    }else{
    packets->pkthdr[packets->packetcount]=*pkthdr;
    packets->packet[packets->packetcount]=(u_char*)malloc(pkthdr->caplen);
    // packets->packet[packets->packetcount]=*packet;
    memcpy(packets->packet[packets->packetcount],packet,pkthdr->caplen);
    }

    // char *timestamp_str = ctime((const time_t *)&pkthdr->ts.tv_sec);
    // printf("###--------------------------------###\n");
    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n",packets->packetcount,pkthdr->ts.tv_sec,pkthdr->ts.tv_usec,pkthdr->caplen);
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
    printf("L2(ethernet): ");
    printf("Dst MAC: %02x:%02x:%02x:%02x:%02x:%02x |",
           eth_header->ether_dhost[0], eth_header->ether_dhost[1], eth_header->ether_dhost[2],
           eth_header->ether_dhost[3], eth_header->ether_dhost[4], eth_header->ether_dhost[5]);

    printf("Src MAC: %02x:%02x:%02x:%02x:%02x:%02x |",
           eth_header->ether_shost[0], eth_header->ether_shost[1], eth_header->ether_shost[2],
           eth_header->ether_shost[3], eth_header->ether_shost[4], eth_header->ether_shost[5]);
    
           uint16_t ether_type = ntohs(eth_header->ether_type);
    
    printf("EtherType: ");

    


    // Check the EtherType to see what kind of packet is inside
    if (ether_type == ETHERTYPE_IP) { // ETHERTYPE_IP is a constant for 0x0800

        const struct ip *ip_hdr;

        //ip header starts just after ether header
        ip_hdr=(const struct ip*)(packet+sizeof(struct ether_header));

        printf("IPv4 (0x%04x)\n",ether_type);
        printf("L3 (IPv4): ");
        printf("Src IP: %s | ",inet_ntoa(ip_hdr->ip_src));
        printf("Dest IP: %s | ",inet_ntoa(ip_hdr->ip_dst));
        // printf("Protocol: %d | ",ip_hdr->ip_p);
        printf("Protocol: ");
        if(ip_hdr->ip_p == 6){
            printf("TCP (6) | ");
        }else if(ip_hdr->ip_p == 17){
            printf("UDP (17) | ");
        }
        printf("TTL: %d | ",ntohs(ip_hdr->ip_ttl));
        printf("ID: %d | ",ntohs(ip_hdr->ip_id));
        printf("Total length: %d | ",ntohs(ip_hdr->ip_len));
        printf("Header length: %d bytes\n",ntohs(ip_hdr->ip_hl *4));

        //diving into   L4

        // for tcp 
        if(ip_hdr->ip_p == 6){
            printf("L4 (TCP): ");
            struct tcphdr* tcp = (struct tcphdr*)((unsigned char*)ip_hdr + ip_hdr->ip_hl*4);
            printf("Source port: %u%s | ",ntohs(tcp->th_sport),port_to_str(ntohs(tcp->th_sport)));
            printf("Dst Port: %u%s | ",ntohs(tcp->th_dport),port_to_str(ntohs(tcp->th_dport)));
            // dst_port=ntohs(tcp->th_dport);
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

            //L7 layer

            unsigned char* payload=(unsigned char*)tcp + tcp->th_off*4;
            int payload_len=ntohs(ip_hdr->ip_len) - ip_hdr->ip_hl*4 - tcp->th_off*4;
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

        else if(ip_hdr->ip_p == 17){
            printf("L4 (UDP): ");
            struct udphdr* udp = (struct udphdr*)((unsigned char*)ip_hdr + ip_hdr->ip_hl*4);
            printf("Src Port: %u%s | ",ntohs(udp->uh_sport),port_to_str(ntohs(udp->uh_sport)));
            printf("Dst Port: %u%s | ",ntohs(udp->uh_dport),port_to_str(ntohs(udp->uh_sport)));
            // dst_port=ntohs(udp->uh_dport);
            printf("Length: %u | ",ntohs(udp->uh_ulen));
            printf("Checksum: 0x%04x\n",udp->uh_sum);

            //L7 layer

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
        printf("unknown \n");
    }
    printf("###----------------------------###\n");
    // printf("(0x%04x)\n",ether_type);

    
    if(packets->packetcount<MAX_PACKETS){
    packets->packetcount++;
    }
}

void sniff(pcap_if_t *list[MAX_INTERFACE], int type, int devindex){
    printf("you selected %s\n", list[devindex]->name);

    if(type==3){
        if(packets==NULL){
            printf("no previous session exists\n");
            return;
        }
        printf("printing previoous session packets-------------------\n");
        printf("no of packets stored is %d\n",packets->packetcount);
        for(int i=0;i<packets->packetcount;i++){
    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n",i,packets->pkthdr[i].ts.tv_sec,packets->pkthdr[i].ts.tv_usec,packets->pkthdr[i].caplen);
        }
        return;
    }

    // packetlist packets;
    free(packets);
    packets=(packetlist*)malloc(sizeof(packetlist));
    packets->packetcount=0;
    
    if(type==2){
        printf("choose filters\n");
        printf("1.HTTP\n2.HTTPS\n3.DNS\n4.ARP\n5.TCP\n6.UDP\n");
        scanf("%d",&filter);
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
        pcap_loop(handle,-1,packet_handler,(u_char*)(packets));

        pcap_close(handle);
//llm code ends//(img 4-7)
}
int main() {
    /* Register SIGINT handler so Ctrl-C can interrupt captures and return to the menu */
    signal(SIGINT, sigint_handler);
    // freopen("output.log","w",stdout);
    while (1) {
        pcap_if_t *alldevs = NULL;
        pcap_if_t *d;
        char errbuf[PCAP_ERRBUF_SIZE];

        printf("Network Interfaces:\n");
        printf("-------------------\n");
        printf("searching for available interfaces..");

        if (pcap_findalldevs(&alldevs, errbuf) == -1) {
            fprintf(stderr, "pcap_findalldevs failed: %s\n", errbuf);
            return 1; /* not fatal to program, but restart loop */
        }
        printf("Found\n");
        int seen_intrf = 0;
        pcap_if_t *list[MAX_INTERFACE] = {0};
        for (d = alldevs; d != NULL && seen_intrf < MAX_INTERFACE; d = d->next) {
            printf("%d. %s", seen_intrf + 1, d->name);
            if (d->description) printf(" (%s)", d->description);
            printf("\n");
            list[seen_intrf] = d;
            seen_intrf++;
        }

    printf("\nselect an interface to sniff: ");
    int intrf_selection;
    if (!read_int_or_handle_sigint(&intrf_selection)) {
        pcap_freealldevs(alldevs);
        continue;
    }
    if (intrf_selection < 1 || intrf_selection > seen_intrf) {
        printf("Invalid selection.\n");
        pcap_freealldevs(alldevs);
        continue;
    }
    printf("interface '%s' selected. What's next ?\n", list[intrf_selection-1]->name);
    printf("1. Start Sniffing (All Packets)\n2. Start Sniffing (With Filters) <-- To be implemented later\n3. Inspect Last Session <-- To be implemented later\n4. Exit C-Shark\n");

    int typeofsniff;
    if (!read_int_or_handle_sigint(&typeofsniff)) {
        pcap_freealldevs(alldevs);
        continue;
    }
    if(typeofsniff==4){
        pcap_freealldevs(alldevs);
        return 0;
    }
    sniff(list,typeofsniff,intrf_selection-1);
    filter=-1;
    pcap_freealldevs(alldevs);

}
    return 0;
}