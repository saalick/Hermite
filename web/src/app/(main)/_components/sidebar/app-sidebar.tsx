"use client";

import Link from "next/link";

import { useShallow } from "zustand/react/shallow";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { CompanySwitcher } from "./company-switcher";
import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";

export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const currentUser = useCurrentUser();
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible}>
      <SidebarHeader>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild className="h-12">
              <Link prefetch={false} href="/function/tasks" aria-label={APP_CONFIG.name}>
                {/* Collapsed icon — light variant */}
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src="/logo.svg"
                  alt=""
                  width={28}
                  height={28}
                  className="shrink-0 hidden group-data-[collapsible=icon]:block dark:group-data-[collapsible=icon]:hidden"
                />
                {/* Collapsed icon — dark variant */}
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src="/hermite-symbol-white.png"
                  alt=""
                  width={28}
                  height={28}
                  className="shrink-0 hidden dark:group-data-[collapsible=icon]:block"
                />
                {/* Expanded wordmark — light variant */}
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src="/logo-wordmark.svg"
                  alt={APP_CONFIG.name}
                  width={160}
                  height={28}
                  className="h-7 w-auto group-data-[collapsible=icon]:hidden dark:hidden"
                />
                {/* Expanded wordmark — dark variant */}
                {/* eslint-disable-next-line @next/next/no-img-element */}
                <img
                  src="/hermite-wordmark-white.png"
                  alt={APP_CONFIG.name}
                  width={160}
                  height={28}
                  className="hidden h-7 w-auto dark:block dark:group-data-[collapsible=icon]:hidden"
                />
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
        <CompanySwitcher />
      </SidebarHeader>
      <SidebarContent>
        <NavMain items={sidebarItems} />
        {/* <NavDocuments items={data.documents} /> */}
        {/* <NavSecondary items={data.navSecondary} className="mt-auto" /> */}
      </SidebarContent>
      <SidebarFooter>
        <NavUser user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
