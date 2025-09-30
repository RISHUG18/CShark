#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <net/if_arp.h>
#include <time.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <math.h>

#define MAX_PACKETS 10000
#define MAX_INTERFACE 30
#define NAME_LENGTH 100
