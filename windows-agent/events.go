package main

import (
	"encoding/xml"
	"time"
)

type eventInfo struct {
	ID       int       `json:"id"`
	Provider string    `json:"provider"`
	At       time.Time `json:"at"`
}
type channel struct {
	Count  int         `json:"count"`
	Recent []eventInfo `json:"recent,omitempty"`
}
type summary map[string]*channel

// Project only the event header. Never include UserData, EventData or messages.
func parseEvent(data string) (eventInfo, bool) {
	var raw struct {
		ID       int `xml:"System>EventID"`
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"System>Provider"`
		Created struct {
			Time string `xml:"SystemTime,attr"`
		} `xml:"System>TimeCreated"`
	}
	if xml.Unmarshal([]byte(data), &raw) != nil || raw.ID < 0 || raw.ID > 65535 || len(raw.Provider.Name) > 192 {
		return eventInfo{}, false
	}
	at, err := time.Parse(time.RFC3339Nano, raw.Created.Time)
	return eventInfo{raw.ID, raw.Provider.Name, at.UTC()}, err == nil
}
