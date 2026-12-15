package s7commplus_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/gijzelaerr/s7commplus-go"
)

func Example() {
	ctx := context.Background()
	client, err := s7commplus.DialHostPort(ctx, "192.168.0.1", 102, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	data, err := client.ReadDB(1, 0, 4)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("DB1.DBB0..3: % x\n", data)
}

func ExampleDialHostPort_tls() {
	var fingerprint []byte // SHA-256 of the PLC's certificate, 32 bytes
	client, err := s7commplus.DialHostPort(context.Background(), "192.168.0.1", 102, &s7commplus.Options{
		TLS:                true,
		TLSCertFingerprint: fingerprint,
		Password:           "secret",
	})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
}

func ExampleClient_ReadValue() {
	client, err := s7commplus.DialHostPort(context.Background(), "192.168.0.1", 102, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	// A leaf gives a Go value, a struct a map[string]any and an array a []any.
	speed, err := client.ReadValue("Motor.speed")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(speed)
	if err := client.WriteValue("Motor.setpoint", 1500.0); err != nil {
		log.Fatal(err)
	}
}

func ExampleClient_Subscribe() {
	client, err := s7commplus.DialHostPort(context.Background(), "192.168.0.1", 102, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	addresses, err := client.ResolveTags([]string{"Motor.speed"})
	if err != nil {
		log.Fatal(err)
	}
	id, err := client.Subscribe([]s7commplus.SubscriptionItem{s7commplus.SubscriptionItemOf(addresses[0])},
		&s7commplus.SubscribeOptions{Cycle: 100 * time.Millisecond})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Unsubscribe(id)
	for range 10 {
		n, err := client.ReceiveNotification(5 * time.Second)
		if errors.Is(err, s7commplus.ErrTimeout) {
			continue // nothing changed; the session stays open
		}
		if err != nil {
			log.Fatal(err)
		}
		for _, item := range n.Items {
			fmt.Println(item.Reference, item.Value.Bytes())
		}
	}
}

func ExampleClient_GetComments() {
	client, err := s7commplus.DialHostPort(context.Background(), "192.168.0.1", 102, nil)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	// The preset dictionaries, e.g. the zlib_dicts directory of the s7commplus Python package.
	dicts, err := s7commplus.LoadZlibDictionaries("zlib_dicts")
	if err != nil {
		log.Fatal(err)
	}
	comments, err := client.GetComments(dicts, 1_000_000, 64)
	if err != nil {
		log.Fatal(err)
	}
	for _, name := range comments.Names() {
		text, _ := comments.Find(name, "")
		fmt.Println(name, text)
	}
}
