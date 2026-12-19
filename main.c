#include <sys/types.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <curl/curl.h>
#include <cjson/cJSON.h>
#include <microhttpd.h>
#include <signal.h>
#include <unistd.h>

#define MAX_RESPONSE_SIZE (1024 * 1024)
#define MAX_HOST_SCAN 64
#define PORT 8000

typedef struct {
    int id;
    char *ip;
    char *key;
    char *sec;
    char *iface;
    char json_key[64];
} OpnsenseHost;

struct AppConfig {
    char api_token[256];
    OpnsenseHost *hosts;
    size_t host_count;
};

static struct AppConfig app_config;

/* Used to keep the daemon running until SIGTERM/SIGINT */
static volatile sig_atomic_t keep_running = 1;

static void handle_signal(int sig) {
    (void)sig;
    keep_running = 0;
}

static void free_hosts(void) {
    for (size_t i = 0; i < app_config.host_count; i++) {
        free(app_config.hosts[i].ip);
        free(app_config.hosts[i].key);
        free(app_config.hosts[i].sec);
        free(app_config.hosts[i].iface);
    }
    free(app_config.hosts);
    app_config.hosts = NULL;
    app_config.host_count = 0;
}

static int constant_time_equals(const char *a, const char *b) {
    if (!a || !b) return 0;

    size_t len_a = strlen(a);
    size_t len_b = strlen(b);
    size_t max_len = len_a > len_b ? len_a : len_b;
    unsigned char diff = (unsigned char)(len_a != len_b);

    for (size_t i = 0; i < max_len; i++) {
        unsigned char ca = (i < len_a) ? (unsigned char)a[i] : 0;
        unsigned char cb = (i < len_b) ? (unsigned char)b[i] : 0;
        diff |= (unsigned char)(ca ^ cb);
    }
    return diff == 0;
}

static int has_valid_bearer_header(const char *auth_header, const char *token) {
    static const char prefix[] = "Bearer ";
    if (!auth_header) return 0;
    if (strncasecmp(auth_header, prefix, sizeof(prefix) - 1) != 0) return 0;
    return constant_time_equals(auth_header + (sizeof(prefix) - 1), token);
}

struct MemoryStruct {
    char *memory;
    size_t size;
};

static size_t curl_write_cb(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t realsize = size * nmemb;
    struct MemoryStruct *mem = (struct MemoryStruct *)userp;

    if (mem->size + realsize > MAX_RESPONSE_SIZE) return 0;

    char *ptr = realloc(mem->memory, mem->size + realsize + 1);
    if (ptr == NULL) return 0;

    mem->memory = ptr;
    memcpy(&(mem->memory[mem->size]), contents, realsize);
    mem->size += realsize;
    mem->memory[mem->size] = 0;

    return realsize;
}

/* Extracts the IP directly from message -> ipv4 -> value -> [0] -> ipaddr */
static void extract_ip_from_json(const char *json_str, char *output, size_t out_len) {
    snprintf(output, out_len, "Not Found");
    cJSON *json = cJSON_Parse(json_str);
    if (!json) return;

    cJSON *msg = cJSON_GetObjectItemCaseSensitive(json, "message");
    if (msg) {
        cJSON *ipv4_obj = cJSON_GetObjectItemCaseSensitive(msg, "ipv4");
        if (ipv4_obj) {
            cJSON *val = cJSON_GetObjectItemCaseSensitive(ipv4_obj, "value");
            if (val && cJSON_IsArray(val)) {
                cJSON *elem = cJSON_GetArrayItem(val, 0);
                if (elem) {
                    cJSON *ipaddr = cJSON_GetObjectItemCaseSensitive(elem, "ipaddr");
                    if (ipaddr && cJSON_IsString(ipaddr) && ipaddr->valuestring) {
                        /* Strip CIDR suffix (e.g., /27) */
                        const char *slash = strchr(ipaddr->valuestring, '/');
                        if (slash) {
                            size_t len = slash - ipaddr->valuestring;
                            if (len >= out_len) len = out_len - 1;
                            strncpy(output, ipaddr->valuestring, len);
                            output[len] = '\0';
                        } else {
                            snprintf(output, out_len, "%s", ipaddr->valuestring);
                        }
                    }
                }
            }
        }
    }

    cJSON_Delete(json);
}

static void fetch_opnsense_ip(const char* target_ip, const char* api_key, const char* api_sec, const char* iface, char *ip_buffer, size_t buf_len) {
    if (!target_ip || !api_key || !api_sec || !iface) {
        snprintf(ip_buffer, buf_len, "Unconfigured");
        return;
    }

    CURL *curl = curl_easy_init();
    if (!curl) {
        snprintf(ip_buffer, buf_len, "CURL Error");
        return;
    }

    struct MemoryStruct chunk = { NULL, 0 };
    static const char url_fmt[] = "https://%s/api/interfaces/overview/getInterface/%s";
    int url_len = snprintf(NULL, 0, url_fmt, target_ip, iface);
    if (url_len < 0) {
        snprintf(ip_buffer, buf_len, "Unreachable");
        curl_easy_cleanup(curl);
        return;
    }

    char *url = malloc((size_t)url_len + 1);
    if (!url) {
        snprintf(ip_buffer, buf_len, "Unreachable");
        curl_easy_cleanup(curl);
        return;
    }
    snprintf(url, (size_t)url_len + 1, url_fmt, target_ip, iface);

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
    curl_easy_setopt(curl, CURLOPT_USERNAME, api_key);
    curl_easy_setopt(curl, CURLOPT_PASSWORD, api_sec);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, (void *)&chunk);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 5L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);

    CURLcode res = curl_easy_perform(curl);
    if (res == CURLE_OK) {
        long http_code = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
        if (http_code >= 200 && http_code < 300) {
            if (chunk.memory) {
                extract_ip_from_json(chunk.memory, ip_buffer, buf_len);
            } else {
                snprintf(ip_buffer, buf_len, "Not Found");
            }
        } else if (http_code > 0) {
            snprintf(ip_buffer, buf_len, "HTTP %ld", http_code);
        } else {
            snprintf(ip_buffer, buf_len, "Unreachable");
        }
    } else {
        snprintf(ip_buffer, buf_len, "Unreachable");
    }

    free(url);
    free(chunk.memory);
    curl_easy_cleanup(curl);
}

/* Helper to send static text responses for errors */
static enum MHD_Result send_text_response(struct MHD_Connection *connection, int status_code, const char *text,
                                          const char *header_name, const char *header_value) {
    struct MHD_Response *response = MHD_create_response_from_buffer(strlen(text), (void *)text, MHD_RESPMEM_PERSISTENT);
    if (!response) return MHD_NO;
    MHD_add_response_header(response, "Content-Type", "text/plain");
    if (header_name && header_value) {
        MHD_add_response_header(response, header_name, header_value);
    }
    enum MHD_Result ret = MHD_queue_response(connection, status_code, response);
    MHD_destroy_response(response);
    return ret;
}

/* Main Request Router */
static enum MHD_Result answer_to_connection(void *cls, struct MHD_Connection *connection,
                                          const char *url, const char *method,
                                          const char *version, const char *upload_data,
                                          size_t *upload_data_size, void **con_cls) {
    (void)cls;
    (void)version;
    (void)upload_data;

    if (NULL == *con_cls) {
        *con_cls = (void *)1;
        return MHD_YES;
    }

    /* Drain any request body before handling the request. */
    if (*upload_data_size != 0) {
        *upload_data_size = 0;
        return MHD_YES;
    }
    *con_cls = NULL;

    /* 1. Strict Path Enforcement */
    if (strcmp(url, "/api/ips") != 0) {
        return send_text_response(connection, MHD_HTTP_NOT_FOUND, "Not Found\n", NULL, NULL);
    }

    /* 2. Strict Method Enforcement */
    if (strcmp(method, "GET") != 0) {
        return send_text_response(connection, MHD_HTTP_METHOD_NOT_ALLOWED, "Method Not Allowed\n", "Allow", "GET");
    }

    /* 3. Authentication (?apikey= query parameter OR Authorization: Bearer header) */
    int authenticated = 0;

    /* Check 3a: Query parameter ?apikey=... */
    const char *query_token = MHD_lookup_connection_value(connection, MHD_GET_ARGUMENT_KIND, "apikey");
    if (query_token && constant_time_equals(query_token, app_config.api_token)) {
        authenticated = 1;
    }

    /* Check 3b: Fallback to Authorization: Bearer header */
    if (!authenticated) {
        const char *auth_header = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Authorization");
        if (has_valid_bearer_header(auth_header, app_config.api_token)) {
            authenticated = 1;
        }
    }

    if (!authenticated) {
        return send_text_response(connection, MHD_HTTP_UNAUTHORIZED, "Unauthorized\n", "WWW-Authenticate", "Bearer");
    }

    /* 4. Generate JSON Response */
    cJSON *res_json = cJSON_CreateObject();
    if (!res_json) {
        return send_text_response(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Internal Server Error\n", NULL, NULL);
    }

    /* 5. Iterate through all configured dynamic hosts.
     * Upstream requests are performed sequentially on MHD's single event
     * loop, with up to 5s timeout per host, so one slow host delays every request. */
    for (size_t i = 0; i < app_config.host_count; i++) {
        OpnsenseHost *h = &app_config.hosts[i];
        char fetched_ip[64];
        fetch_opnsense_ip(h->ip, h->key, h->sec, h->iface, fetched_ip, sizeof(fetched_ip));
        cJSON_AddStringToObject(res_json, h->json_key, fetched_ip);
    }

    char *json_str = cJSON_PrintUnformatted(res_json);
    cJSON_Delete(res_json);
    if (!json_str) {
        return send_text_response(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Internal Server Error\n", NULL, NULL);
    }

    struct MHD_Response *response = MHD_create_response_from_buffer(strlen(json_str), (void *)json_str, MHD_RESPMEM_MUST_COPY);
    if (!response) {
        cJSON_free(json_str);
        return send_text_response(connection, MHD_HTTP_INTERNAL_SERVER_ERROR, "Internal Server Error\n", NULL, NULL);
    }
    MHD_add_response_header(response, "Content-Type", "application/json");
    enum MHD_Result ret = MHD_queue_response(connection, MHD_HTTP_OK, response);

    MHD_destroy_response(response);
    cJSON_free(json_str);

    return ret;
}

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    /* Load Configuration Once at Startup */
    const char *token = getenv("API_TOKEN");
    if (!token || token[0] == '\0') {
        fprintf(stderr, "FATAL: API_TOKEN environment variable is required.\n");
        return EXIT_FAILURE;
    }
    if (strlen(token) >= sizeof(app_config.api_token)) {
        fprintf(stderr, "FATAL: API_TOKEN is too long (max %zu characters).\n", sizeof(app_config.api_token) - 1);
        return EXIT_FAILURE;
    }
    snprintf(app_config.api_token, sizeof(app_config.api_token), "%s", token);

    /* Dynamically discover OPNSENSE<N>_ environment variables */
    app_config.hosts = NULL;
    app_config.host_count = 0;

    for (int i = 1; i <= MAX_HOST_SCAN; i++) {
        char env_ip[64], env_key[64], env_sec[64], env_int[64];
        snprintf(env_ip, sizeof(env_ip), "OPNSENSE%d_IP", i);
        snprintf(env_key, sizeof(env_key), "OPNSENSE%d_KEY", i);
        snprintf(env_sec, sizeof(env_sec), "OPNSENSE%d_SECRET", i);
        snprintf(env_int, sizeof(env_int), "OPNSENSE%d_INT", i);

        const char *ip = getenv(env_ip);
        const char *key = getenv(env_key);
        const char *sec = getenv(env_sec);
        const char *iface = getenv(env_int);

        if (ip && key && sec) {
            OpnsenseHost *new_hosts = realloc(app_config.hosts, (app_config.host_count + 1) * sizeof(OpnsenseHost));
            if (!new_hosts) {
                fprintf(stderr, "FATAL: Out of memory while loading host configuration.\n");
                free_hosts();
                return EXIT_FAILURE;
            }
            app_config.hosts = new_hosts;

            char *ip_copy = strdup(ip);
            char *key_copy = strdup(key);
            char *sec_copy = strdup(sec);
            char *iface_copy = strdup(iface ? iface : "vmx0");
            if (!ip_copy || !key_copy || !sec_copy || !iface_copy) {
                free(ip_copy);
                free(key_copy);
                free(sec_copy);
                free(iface_copy);
                fprintf(stderr, "FATAL: Out of memory while loading host configuration.\n");
                free_hosts();
                return EXIT_FAILURE;
            }

            OpnsenseHost *host = &app_config.hosts[app_config.host_count];
            host->id = i;
            host->ip = ip_copy;
            host->key = key_copy;
            host->sec = sec_copy;
            host->iface = iface_copy;
            snprintf(host->json_key, sizeof(host->json_key), "fw%d_public_ip", i);

            app_config.host_count++;
        }
    }

    printf("Loaded %zu OPNsense host configuration(s).\n", app_config.host_count);

    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
        fprintf(stderr, "FATAL: Failed to initialize libcurl.\n");
        free_hosts();
        return EXIT_FAILURE;
    }

    /* Start the HTTP Daemon */
    struct MHD_Daemon *daemon = MHD_start_daemon(
        MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_ERROR_LOG,   
        PORT, NULL, NULL,   
        &answer_to_connection, NULL,   
        MHD_OPTION_END
    );

    if (NULL == daemon) {
        fprintf(stderr, "FATAL: Failed to start libmicrohttpd server.\n");
        curl_global_cleanup();
        free_hosts();
        return EXIT_FAILURE;
    }
    
    printf("Server listening on port %d...\n", PORT);

    sigset_t shutdown_mask, old_mask;
    sigemptyset(&shutdown_mask);
    sigaddset(&shutdown_mask, SIGTERM);
    sigaddset(&shutdown_mask, SIGINT);
    sigprocmask(SIG_BLOCK, &shutdown_mask, &old_mask);

    while (keep_running) {
        sigsuspend(&old_mask);
    }

    sigprocmask(SIG_SETMASK, &old_mask, NULL);

    printf("\nShutting down server gracefully...\n");
    MHD_stop_daemon(daemon);
    curl_global_cleanup();
    free_hosts();

    return EXIT_SUCCESS;
}
