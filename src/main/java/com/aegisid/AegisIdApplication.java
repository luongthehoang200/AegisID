package com.aegisid;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class AegisIdApplication {

    public static void main(String[] args) {
        SpringApplication.run(AegisIdApplication.class, args);
    }
}
