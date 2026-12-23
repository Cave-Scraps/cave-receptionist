package com.cavescraps.bastion;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan(basePackages = "com.cavescraps.bastion")
public class BastionGatewayApplication {

    public static void main(String[] args) {
        SpringApplication.run(BastionGatewayApplication.class, args);
    }
}