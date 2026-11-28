package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"

	"github.com/gorilla/mux"
	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
)

type Page struct {
	ID       string `json:"id,omitempty" bson:"_id,omitempty"`
	Title    string `json:"title" bson:"title"`
	HTMLBody string `json:"htmlBody" bson:"htmlBody"`
	Views    int    `json:"views" bson:"views"`
}

type Notice struct {
	Text string `json:"text"`
}

var collection *mongo.Collection

func respondWithJSON(w http.ResponseWriter, code int, payload interface{}) {
	response, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(response)
}

func createPage(w http.ResponseWriter, r *http.Request) {
	var page Page
	if err := json.NewDecoder(r.Body).Decode(&page); err != nil {
		http.Error(w, "invalid body", http.StatusBadRequest)
		return
	}
	if _, err := collection.InsertOne(context.TODO(), page); err != nil {
		http.Error(w, "insert failed", http.StatusInternalServerError)
		return
	}
	respondWithJSON(w, http.StatusCreated, page)
}

func listPages(w http.ResponseWriter, r *http.Request) {
	cursor, err := collection.Find(context.TODO(), bson.M{})
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	var pages []Page
	if err := cursor.All(context.TODO(), &pages); err != nil {
		http.Error(w, "decode failed", http.StatusInternalServerError)
		return
	}
	respondWithJSON(w, http.StatusOK, pages)
}

func getNotice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(Notice{Text: "<b>Maintenance tonight</b>"})
}

func main() {
	client, err := mongo.Connect(context.TODO(), options.Client().ApplyURI("mongodb://localhost:27017"))
	if err != nil {
		log.Fatal(err)
	}
	collection = client.Database("cms").Collection("pages")

	r := mux.NewRouter()
	api := r.PathPrefix("/api").Subrouter()
	api.HandleFunc("/pages", listPages).Methods("GET")
	api.HandleFunc("/pages", createPage).Methods("POST")
	api.HandleFunc("/notice", getNotice).Methods("GET")
	log.Fatal(http.ListenAndServe(":8080", r))
}
