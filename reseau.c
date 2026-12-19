#include <stdio.h>
#include <winsock2.h>

int main(void) {
    // Initialisation de Winsock
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        printf("Erreur lors du demarrage de Winsock : %d\n", WSAGetLastError());
        return 1;
    }

    // ici je crée un socket TCP
    SOCKET serveur = socket(AF_INET, SOCK_STREAM, 0);
    if (serveur == INVALID_SOCKET) {
        printf("Erreur lors de la création du socket : %d\n", WSAGetLastError());
        WSACleanup();
        return 1;
    }


    // ici je prépare l'adresse du serveur
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY; // écoute sur toutes les interfaces réseau
    addr.sin_port = htons(5140);       // port TCP choisi

    // ici je fais le bind du socket à l'adresse du serveur
    if (bind(serveur, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        printf("Erreur lors du bind : %d\n", WSAGetLastError());
        closesocket(serveur);
        WSACleanup();
        return 1;
    }

    // ici je mets le socket en mode écoute
    if (listen(serveur , 1)== SOCKET_ERROR){
        printf("Erreur lors du listen : %d\n", WSAGetLastError());
        return 1;
    }

    FILE *sortie = fopen("auth.log", "a");// ouverture du fichier auth.log en mode ajout
    if (sortie == NULL) {
        fprintf(stderr, "Erreur: impossible d'ouvrir auth.log\n");
        return 1;
    }

    printf("j'attends ...");
    fflush(stdout);// ici je force l'affichage tout de suite

    // boucle infinie pour accepter les connexions entrantes
    while (1) {
        SOCKET client = accept(serveur, NULL, NULL);
        if (client == INVALID_SOCKET) {
            printf("Erreur lors de l'accept : %d\n", WSAGetLastError());
            continue;
        }

        printf("Client connecte\n");

        char buf[1024];
        char ligne[2048];
        int len = 0;
        int n;

        // ici je lis les données du client
        while ((n = recv(client, buf, sizeof(buf), 0)) > 0) {
            fwrite(buf, 1, n, stdout);
            for (int i = 0; i < n; i++) {
                if (buf[i] == '\n') {
                    ligne[len] = '\0';
                    printf("ligne recue : %s\n", ligne);
                    fprintf(sortie, "%s\n", ligne);
                    fflush(sortie);
                    len = 0;
                } else if (len < (int)sizeof(ligne) - 1) {
                    ligne[len++] = buf[i];
                }
            }
            fflush(stdout);
        }

        if (n == SOCKET_ERROR) {
            printf("Erreur lors du recv : %d\n", WSAGetLastError());
        } else if (len > 0) {
            ligne[len] = '\0';
            printf("ligne recue : %s\n", ligne);
            fprintf(sortie, "%s\n", ligne);
            fflush(sortie);
        }

        printf("Client deconnecte\n");
        closesocket(client);
    }

    closesocket(serveur);
    fclose(sortie);
    WSACleanup();
    return 0;
}