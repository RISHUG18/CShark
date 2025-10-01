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
    u_char packet[MAX_PACKETS];
}packetlist;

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
//for storing the packets from previous sessions
packetlist packets;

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
    packets->pkthdr[packets->packetcount]=*pkthdr;
    packets->packet[packets->packetcount]=*packet;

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
        printf("TTL: %d | ",ip_hdr->ip_ttl);
        printf("ID: %d | ",ip_hdr->ip_id);
        printf("Total length: %d | ",ip_hdr->ip_len);
        printf("Header length: %d bytes\n",ip_hdr->ip_hl *4);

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

    } else {
        printf("unknown \n");
    }
    printf("###----------------------------###\n");
    // printf("(0x%04x)\n",ether_type);

    

    packets->packetcount++;
}

void sniff(struct ifaddrs *list[MAX_INTERFACE],int type,int devindex){
    printf("you selected %s\n",list[devindex]->ifa_name);

    // packetlist packets;
    packets.packetcount=0;

    if(type==1){
        char errbuf[PCAP_ERRBUF_SIZE];
        pcap_t *handle;

//llm code starts//
        // Open the device for sniffing
    // pcap_open_live(device, snapshot_length, promiscuous_mode, timeout_ms, errbuf)
        handle = pcap_open_live(list[devindex]->ifa_name,BUFSIZ,1,1000,errbuf);

        if(handle==NULL){
            fprintf(stderr,"could not open device %s for sniffing: %s\n",list[devindex]->ifa_name,errbuf);
            return ;
        }

        // Make the handle visible to the SIGINT handler
        current_pcap_handle = handle;

        // Start the capture loop. It will call packet_handler for each packet.
    // pcap_loop(handle, num_packets_to_capture, callback_function, user_data)
    // A value of -1 for num_packets means it will loop forever.
        pcap_loop(handle,-1,packet_handler,(u_char*)&packets);

        pcap_close(handle);
//llm code ends//(img 4-7)
    }
}
int main() {
    /* Register SIGINT handler so Ctrl-C can interrupt captures and return to the menu */
    signal(SIGINT, sigint_handler);

    while (1) {
        struct ifaddrs *myaddrs, *ifa;
        int status;

    printf("Network Interfaces:\n");
    printf("-------------------\n");
    printf("searching for avaialbale interface..");

    // Get a linked list of interface structures
    //makes a linked list for all the type it offers like ipv4,ipv6 etc. will constitue different entries in the linked list
    status = getifaddrs(&myaddrs);
    if (status != 0) {
        perror("getifaddrs failed");
        exit(EXIT_FAILURE);
    }

    printf("Found!\n\n");
    // for storing the unique name of interfaces
    char *seen[MAX_INTERFACE];
    //tells the number of unique inetrface on the network
    int seen_intrf=0;

    //list of interfaces to be used later in the project
    struct ifaddrs *list[MAX_INTERFACE];

    //allocating the size for each of them
    for(int i=0;i<MAX_INTERFACE;i++){

        //this line is not required since getifaddrs already allocates it for us
        // list[i]=(struct ifaddrs*)malloc(sizeof(struct ifaddrs*));
        seen[i]=(char*)malloc(NAME_LENGTH*sizeof(char));
    }
    // Walk through the linked list
    for (ifa = myaddrs; ifa != NULL; ifa = ifa->ifa_next) {
        // Check if the interface has an address
        if (ifa->ifa_addr == NULL) {
            continue;
        }
        
        //for storing if the interface has been seen or not
        int fl=0;
        for(int i=0;i<seen_intrf;i++){
            if(strcmp(seen[i],ifa->ifa_name)==0){
                fl=1;
                break;
            }
        }
        //for the case when the interface has already been seen
        if(fl){
            continue;
        }

        printf("%d. %s\n",seen_intrf+1,ifa->ifa_name);
        strcpy(seen[seen_intrf],ifa->ifa_name);
        list[seen_intrf+1]=ifa;
        seen_intrf++;
    }

    printf("\nselect an interface to sniff: ");
    int intrf_selection;
    scanf("%d",&intrf_selection);
    printf("interface '%s' selected. What's next ?\n",list[intrf_selection]->ifa_name);
    printf("1. Start Sniffing (All Packets)\n2. Start Sniffing (With Filters) <-- To be implemented later\n3. Inspect Last Session <-- To be implemented later\n4. Exit C-Shark\n");
    
    int typeofsniff;
    scanf("%d",&typeofsniff);
    if(typeofsniff==4){
        return 0;
    }
    sniff(list,typeofsniff,intrf_selection);
    //freeing the memory 
    for(int i=0;i<MAX_INTERFACE;i++){

        //wrong since it was not allocated by malloc
        // free(list[i]);
        free(seen[i]);
    }
    freeifaddrs(myaddrs);

}
    return 0;
}