#include <stdio.h>
#include <stdlib.h>
#include <errno.h>

#include "decla.h"


int main(int argc, char *argv[]){

    // argc compte les arguments, y compris le nom du programme : il faut au moins un argument fourni.
    if(argc <2){
        // Affiche la syntaxe attendue ; argv[0] est le nom du programme.
        fprintf(stderr, "Usage: %s <seuil>\n", argv[0]);
        // Arrête le programme avec un code d'erreur.
        return 1;
    }

    // strtol y placera l'adresse du premier caractère qui n'a pas été converti.
    char *endptr;
    // Réinitialise errno pour détecter une erreur de conversion causée par strtol.
    errno = 0;
    // Convertit argv[1] en entier long, en base 10.
    long val = strtol(argv[1], &endptr, 10);

    // Refuse un dépassement de long, des caractères restants ou un seuil négatif.
    if(errno == ERANGE || *endptr != '\0' || val < 0){
        // Signale que l'argument fourni n'est pas un seuil valide.
        fprintf(stderr, "Erreur: argument invalide\n");
        // Arrête le programme avec un code d'erreur.
        return 1;
    }
    // Convertit le seuil validé en int pour le reste du programme.
    int seuil = (int)val;




    FILE *out = fopen("auth.log" , "r");

    if(out == NULL){
        fprintf(stderr, "Erreur: impossible d'ouvrir auth.log\n");
        return 1;
    }

    struct Liste liste = {NULL, 0, 0}; // initialisation de la liste

    char ligne[200]; // ici je range une ligne lue
    struct Evenement ev; // ici je range l'événement extrait de la ligne

    // Lecture du fichier ligne par ligne
    while (fgets(ligne , sizeof(ligne) , out) !=NULL)
    {
        if(analyser_ligne(ligne, &ev) == 1){// si la ligne est un événement valide
            
            printf("%s : utilisateur %s, IP %s\n",
                   ev.type == EV_ECHEC ? "ECHEC" : "SUCCES",// affiche le type d'événement, l'utilisateur et l'IP
                   ev.user, ev.ip);// affiche le type d'événement, l'utilisateur et l'IP

            if(ev.type == EV_ECHEC){// si c'est un échec, on ajoute l'IP à la liste
                if(ajouter_echec(&liste , ev.ip) == -1){// si l'ajout échoue, on affiche un message d'erreur et on libère la mémoire
                    fprintf(stderr, "Erreur: impossible d'ajouter l'IP %s\n", ev.ip);
                    fclose(out);// on ferme le fichier
                    free(liste.data);// on libère la mémoire allouée pour le tableau dynamique
                    return 1;
                }
            }
            else if(ev.type == EV_SUCCES){// si c'est un succès, on ajoute l'IP à la liste
                    if(ajouter_succes(&liste , ev.ip) == -1){// si l'ajout échoue, on affiche un message d'erreur et on libère la mémoire
                        fprintf(stderr, "Erreur: impossible d'ajouter l'IP %s\n", ev.ip);
                        fclose(out);// on ferme le fichier
                        free(liste.data);// on libère la mémoire allouée pour le tableau dynamique
                        return 1;
                    }
                }
        }
    }
    
    // Trie la liste des IP par nombre d'échecs décroissant
    qsort(liste.data, liste.taille, sizeof(struct IP), comparer);


    // Affiche toutes les IP et indique celles qui dépassent le seuil.
    for(int i = 0 ; i < liste.taille ; i++){
        printf("%s : %d echec(s), %d succes\n",
               liste.data[i].ip, liste.data[i].compteur, liste.data[i].succes);
        if(liste.data[i].compteur >= seuil){
            printf("  seuil atteint (%d)\n", seuil);
        }
    }


    free(liste.data);// libère la mémoire allouée pour le tableau dynamique

    fclose(out);
}