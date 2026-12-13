#include <stdio.h>
#include <winsock2.h>

int main(void) {
    // ici je démarre Winsock (obligatoire sous Windows)
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    // ici je crée le socket : AF_INET = IPv4
    SOCKET serveur = socket(AF_INET, SOCK_STREAM, 0);

    if(serveur == INVALID_SOCKET){
        printf("Erreur lors de la création du socket : %d\n", WSAGetLastError());
        return 1;
    }

    // ici je décris l'adresse sur laquelle j'écoute
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(5140);

    // TODO : bind(serveur, (struct sockaddr *)&addr, sizeof(addr))
    // TODO : listen(serveur, 1)
    // TODO : afficher "j'attends..."

    // TODO : accept(serveur, NULL, NULL)
    if (bind(serveur,(struct sockaddr *)&addr , sizeof(addr)) == SOCKET_ERROR)
    {
        printf("Erreur lors du bind : %d\n", WSAGetLastError());
        return 1;
    };

    // ici je mets le socket en mode écoute
    if (listen(serveur , 1)== SOCKET_ERROR){
        printf("Erreur lors du listen : %d\n", WSAGetLastError());
        return 1;
    }

    printf("j'attends ...");
    fflush(stdout);// ici je force l'affichage tout de suite

    // ici le programme bloque jusqu'à une connexion
    SOCKET client = accept(serveur, NULL, NULL);

    if(client == INVALID_SOCKET){
        printf("Erreur lors de l'accept : %d\n", WSAGetLastError());
        return 1;
    }

    char buf[1024];
    int n;

    char ligne[2048];
    int len = 0;


    for(int i = 0; i < n ; i++){
        if(buf[i]== '\n'){
            ligne[len] = '\0';
            printf("ligne reçue : %s\n", ligne);
            len = 0;
        }else if(len < (int)sizeof(ligne) - 1){
            ligne[len++] = buf[i];
        }
    }

    // ici je lis tant que le client est connecté
    while ((n = recv(client, buf, sizeof(buf) - 1, 0)) > 0) {
        buf[n] = '\0';
        printf("%s", buf);
    }

    closesocket(client);
    closesocket(serveur);

    // TODO : fermer client et serveur
    WSACleanup();
    return 0;
}