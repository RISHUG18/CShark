#include <stdio.h>      // For printf
#include <stdlib.h>     // For exit
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>      // For getnameinfo
#include <ifaddrs.h>    // For getifaddrs, freeifaddrs
#include <string.h>     // For strcmp
#include "headers.h"

typedef struct packetlist{
    int packetcount;
    struct pcap_pkthdr pkthdr[MAX_PACKETS];
    u_char packet[MAX_PACKETS];
}packetlist;

//for storing the packets from previous sessions
packetlist packets;


void packet_handler(u_char *user_data, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    // pkthdr contains packet metadata (e.g., length, timestamp)
    // packet contains the raw packet data

    packetlist *packets=(packetlist*)user_data;
    packets->pkthdr[packets->packetcount]=*pkthdr;
    packets->packet[packets->packetcount]=*packet;

    char *timestamp_str = ctime((const time_t *)&pkthdr->ts.tv_sec);
    printf("Packet #%d | Timestamp: %s | Length: %d\n",packets->packetcount,timestamp_str,pkthdr->caplen);
    // print_payload(packet,pkthdr->len);

    //printing payload
    printf("packet payload ------------------\n");
    int bytes_to_print = (pkthdr->caplen < 16) ? pkthdr->caplen : 16;
    for(int i=0;i<bytes_to_print;i++){
        printf("%x",packet[i]);
    }
    printf("\n------------\n\n");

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

        // Start the capture loop. It will call packet_handler for each packet.
    // pcap_loop(handle, num_packets_to_capture, callback_function, user_data)
    // A value of -1 for num_packets means it will loop forever.
        pcap_loop(handle,-1,packet_handler,(u_char*)&packets);

        pcap_close(handle);
//llm code ends//(img 4-7)
    }
}
int main() {
    while(1){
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